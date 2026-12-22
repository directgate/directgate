# Patches DirectGate carries for third-party sources it builds, applied when the agent is configured.
#
# directgate_apply_patches(<tree> <patch dir> <inputs var>) applies <patch dir>/*.patch, in name order, to the
# source tree <tree> with git apply, before the caller adds that tree to the build. A patch that is already in
# the tree is left alone, so configuring again, or configuring another build directory over the same checkout,
# changes nothing. A patch that neither applies nor is in the tree stops the configure, and
# agent/patches/README.md says how to bring it up to date.
#
# <inputs var> receives each patch and the tree's files it changes, for the caller to make the configure depend
# on: a patch that was edited, or a tree that was restored to its original state, is applied again by the next
# build. The patches of one directory must not change the same lines, as each is checked against the tree alone.
#
# git needs no repository for this. It runs on an empty one of its own, DIRECTGATE_PATCHES_GIT_DIR, with the tree
# as its work tree, and never on one it would find from the tree.

if(NOT DIRECTGATE_PATCHES_GIT_DIR)
    set(DIRECTGATE_PATCHES_GIT_DIR "${CMAKE_BINARY_DIR}/CMakeFiles/directgate-patches.git")
endif()

# Makes the module's own repository, DIRECTGATE_PATCHES_GIT_DIR, unless it is there already.
function(_directgate_git_init)
    if(EXISTS "${DIRECTGATE_PATCHES_GIT_DIR}/HEAD")
        return()
    endif()

    # git refuses to make a bare repository while GIT_WORK_TREE is set, as it is in some git hooks.
    file(MAKE_DIRECTORY "${DIRECTGATE_PATCHES_GIT_DIR}")
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -E env --unset=GIT_WORK_TREE
                "${GIT_EXECUTABLE}" "--git-dir=${DIRECTGATE_PATCHES_GIT_DIR}" init -q --bare
        RESULT_VARIABLE _dg_result
        OUTPUT_VARIABLE _dg_output
        ERROR_VARIABLE _dg_output)
    if(NOT _dg_result EQUAL 0)
        message(FATAL_ERROR "Could not make ${DIRECTGATE_PATCHES_GIT_DIR}, the repository to apply patches with:\n${_dg_output}")
    endif()
endfunction()

# git apply on <tree>, with the result code and the merged output in <result> and <output>.
function(_directgate_git_apply tree result output)
    # A repository found from the tree would be the wrong one. A copy of a checkout keeps the submodules' .git
    # files, which point at nothing there. A tree inside another repository would be patched by that
    # repository's paths. GIT_DIR and GIT_WORK_TREE from a git hook point somewhere else; the options override
    # them. git checks who owns a repository only when it finds one, so sudo make install may configure again.
    # A checkout with CRLF line endings, the Git for Windows default, still matches.
    execute_process(
        COMMAND "${GIT_EXECUTABLE}" "--git-dir=${DIRECTGATE_PATCHES_GIT_DIR}" "--work-tree=${tree}"
                apply --ignore-whitespace --whitespace=nowarn ${ARGN}
        WORKING_DIRECTORY "${tree}"
        RESULT_VARIABLE _dg_result
        OUTPUT_VARIABLE _dg_output
        ERROR_VARIABLE _dg_output)
    set(${result} "${_dg_result}" PARENT_SCOPE)
    set(${output} "${_dg_output}" PARENT_SCOPE)
endfunction()

function(directgate_apply_patches tree patch_dir inputs_var)
    file(GLOB _dg_patches LIST_DIRECTORIES false "${patch_dir}/*.patch")
    list(SORT _dg_patches)
    set(_dg_inputs "")
    if(NOT _dg_patches)
        set(${inputs_var} "" PARENT_SCOPE)
        return()
    endif()

    if(NOT GIT_EXECUTABLE)
        find_package(Git QUIET)
    endif()
    if(NOT GIT_EXECUTABLE OR NOT EXISTS "${GIT_EXECUTABLE}")
        message(FATAL_ERROR "git is required to apply the patches in ${patch_dir} to ${tree}")
    endif()
    if(NOT EXISTS "${tree}")
        message(FATAL_ERROR "The tree the patches in ${patch_dir} are for is missing: ${tree}")
    endif()

    # Two build directories configured at once over one checkout must not both patch the tree.
    file(LOCK "${patch_dir}/.lock" GUARD FUNCTION TIMEOUT 600 RESULT_VARIABLE _dg_lock)
    if(NOT _dg_lock EQUAL 0)
        message(FATAL_ERROR "Could not lock ${patch_dir}/.lock to apply its patches: ${_dg_lock}")
    endif()
    _directgate_git_init()

    get_filename_component(_dg_name "${patch_dir}" NAME)
    foreach(_dg_patch IN LISTS _dg_patches)
        get_filename_component(_dg_file "${_dg_patch}" NAME)
        _directgate_git_apply("${tree}" _dg_result _dg_output --check --reverse "${_dg_patch}")
        if(_dg_result EQUAL 0)
            message(STATUS "${_dg_name}: ${_dg_file} is applied")
        else()
            # git apply changes nothing unless every hunk applies.
            _directgate_git_apply("${tree}" _dg_result _dg_output "${_dg_patch}")
            if(NOT _dg_result EQUAL 0)
                message(FATAL_ERROR
                    "${_dg_name}: ${_dg_file} could not be applied to ${tree}, and is not in it either. git apply says:\n"
                    "${_dg_output}\n"
                    "When it says the patch does not apply, the tree is another version than the patch was made for, "
                    "or it holds changes of its own: agent/patches/README.md says how to bring the patch up to date.")
            endif()

            _directgate_git_apply("${tree}" _dg_result _dg_output --check --reverse "${_dg_patch}")
            if(NOT _dg_result EQUAL 0)
                message(FATAL_ERROR "${_dg_name}: ${_dg_file} was applied but is not in ${tree}:\n${_dg_output}")
            endif()
            message(STATUS "${_dg_name}: applied ${_dg_file}")
        endif()

        list(APPEND _dg_inputs "${_dg_patch}")
        file(STRINGS "${_dg_patch}" _dg_headers REGEX "^diff --git a/")
        foreach(_dg_header IN LISTS _dg_headers)
            string(REGEX REPLACE "^diff --git a/([^ ]+) b/.*$" "\\1" _dg_path "${_dg_header}")
            if(EXISTS "${tree}/${_dg_path}")
                list(APPEND _dg_inputs "${tree}/${_dg_path}")
            endif()
        endforeach()
    endforeach()

    set(${inputs_var} "${_dg_inputs}" PARENT_SCOPE)
endfunction()
