# The configure-time patching of third-party trees (cmake/patches.cmake), run as a script by CTest.
#
# Each case runs directgate_apply_patches() in a child CMake, on a copy of the files patches/libjuice changes,
# taken back to the original libjuice: a fresh tree, a tree already patched, a CRLF checkout, a tree that has
# other changes, a tree inside some other repository, a copy of a checkout whose .git points at nothing, a tree
# that is a repository of its own, git's variables naming another repository, no git, a configure that holds the
# lock, and two configures at once.
#
#   cmake -DDIRECTGATE_SOURCE_DIR=<agent> -DDIRECTGATE_WORK_DIR=<dir> [-DGIT_EXECUTABLE=<git>] -P patches_smoke.cmake

cmake_minimum_required(VERSION 3.21)

foreach(_var DIRECTGATE_SOURCE_DIR DIRECTGATE_WORK_DIR)
    if(NOT ${_var})
        message(FATAL_ERROR "patches_smoke: ${_var} is required")
    endif()
endforeach()
if(NOT GIT_EXECUTABLE)
    find_package(Git QUIET)
endif()
if(NOT GIT_EXECUTABLE)
    message(FATAL_ERROR "patches_smoke: git is required")
endif()

set(MODULE "${DIRECTGATE_SOURCE_DIR}/cmake/patches.cmake")
set(TREE "${DIRECTGATE_SOURCE_DIR}/libdatachannel/deps/libjuice")
set(WORK "${DIRECTGATE_WORK_DIR}")

set(DIRECTGATE_PATCHES_GIT_DIR "${WORK}/git")
include("${MODULE}")
file(REMOVE_RECURSE "${WORK}")
file(MAKE_DIRECTORY "${WORK}/patches")

# A copy of the patches, so that the lock the cases take is not the one of the source tree.
file(COPY "${DIRECTGATE_SOURCE_DIR}/patches/libjuice" DESTINATION "${WORK}/patches" PATTERN ".lock" EXCLUDE)
set(PATCHES "${WORK}/patches/libjuice")

file(GLOB _patches LIST_DIRECTORIES false "${PATCHES}/*.patch")
list(SORT _patches)
if(NOT _patches)
    message(FATAL_ERROR "patches_smoke: no patches in ${PATCHES}")
endif()

# The files the patches change or add, by their path in the tree.
set(FILES "")
foreach(_patch IN LISTS _patches)
    file(STRINGS "${_patch}" _headers REGEX "^diff --git a/")
    foreach(_header IN LISTS _headers)
        string(REGEX REPLACE "^diff --git a/([^ ]+) b/.*$" "\\1" _path "${_header}")
        list(APPEND FILES "${_path}")
    endforeach()
endforeach()
list(REMOVE_DUPLICATES FILES)

# The configure patched the real tree before this test was built, so it is the result every case must reach.
_directgate_git_init()
foreach(_patch IN LISTS _patches)
    _directgate_git_apply("${TREE}" _result _output --check --reverse "${_patch}")
    if(NOT _result EQUAL 0)
        message(FATAL_ERROR "patches_smoke: ${_patch} is not applied to ${TREE}:\n${_output}")
    endif()
endforeach()

# <dir> becomes a copy of the tree's patched files, taken back to the original.
function(make_original dir)
    file(REMOVE_RECURSE "${dir}")
    foreach(_path IN LISTS FILES)
        if(EXISTS "${TREE}/${_path}")
            get_filename_component(_parent "${dir}/${_path}" DIRECTORY)
            file(COPY "${TREE}/${_path}" DESTINATION "${_parent}")
        endif()
    endforeach()
    set(_reversed "${_patches}")
    list(REVERSE _reversed)
    foreach(_patch IN LISTS _reversed)
        _directgate_git_apply("${dir}" _result _output --reverse "${_patch}")
        if(NOT _result EQUAL 0)
            message(FATAL_ERROR "patches_smoke: could not take ${dir} back to the original:\n${_output}")
        endif()
    endforeach()
endfunction()

# <var> gets the SHA-256 of every patched file in <dir>, CR removed when <strip_cr> is set.
function(digest dir strip_cr var)
    set(_digest "")
    foreach(_path IN LISTS FILES)
        if(EXISTS "${dir}/${_path}")
            file(READ "${dir}/${_path}" _text)
            if(strip_cr)
                string(REPLACE "\r" "" _text "${_text}")
            endif()
            string(SHA256 _hash "${_text}")
            list(APPEND _digest "${_path}=${_hash}")
        else()
            list(APPEND _digest "${_path}=missing")
        endif()
    endforeach()
    set(${var} "${_digest}" PARENT_SCOPE)
endfunction()

file(WRITE "${WORK}/driver.cmake" "
if(NOT DIRECTGATE_PATCHES_GIT_DIR)
    set(DIRECTGATE_PATCHES_GIT_DIR \"${WORK}/git\")
endif()
include(\"${MODULE}\")
directgate_apply_patches(\"\${TREE}\" \"${PATCHES}\" _inputs)
message(STATUS \"inputs: \${_inputs}\")
")

# Runs the driver on <tree> in a child CMake; extra arguments go before -P.
function(run_driver tree result output)
    execute_process(
        COMMAND "${CMAKE_COMMAND}" -DTREE=${tree} ${ARGN} -P "${WORK}/driver.cmake"
        RESULT_VARIABLE _result
        OUTPUT_VARIABLE _output
        ERROR_VARIABLE _output)
    set(${result} "${_result}" PARENT_SCOPE)
    set(${output} "${_output}" PARENT_SCOPE)
endfunction()

# Stops the test with <message> unless the if() condition <condition>, given as code, holds.
function(expect condition message)
    cmake_language(EVAL CODE "if(NOT (${condition}))\nmessage(FATAL_ERROR \"patches_smoke: \${message}\")\nendif()")
endfunction()

digest("${TREE}" FALSE PATCHED)

# A fresh tree is patched into exactly what the real tree holds, and the configure depends on what changed.
make_original("${WORK}/fresh")
digest("${WORK}/fresh" FALSE ORIGINAL)
expect("NOT ORIGINAL STREQUAL PATCHED" "the original files are the patched ones")
run_driver("${WORK}/fresh" _result _output -DGIT_EXECUTABLE=${GIT_EXECUTABLE})
expect("_result EQUAL 0" "a fresh tree was not patched:\n${_output}")
expect("_output MATCHES \"applied 0001-\"" "a fresh tree was not reported as patched:\n${_output}")
expect("_output MATCHES \"inputs: [^\n]*0001-[^\n]*src/agent.c\"" "the inputs miss a patch or a file:\n${_output}")
digest("${WORK}/fresh" FALSE _got)
expect("_got STREQUAL PATCHED" "a fresh tree differs from the patched tree")

# Configuring again finds the patch in the tree and changes nothing.
run_driver("${WORK}/fresh" _result _output -DGIT_EXECUTABLE=${GIT_EXECUTABLE})
expect("_result EQUAL 0" "a patched tree failed to configure:\n${_output}")
expect("_output MATCHES \"is applied\"" "a patched tree was not seen as patched:\n${_output}")
expect("NOT _output MATCHES \"applied 0001-\"" "a patched tree was patched again:\n${_output}")
digest("${WORK}/fresh" FALSE _got)
expect("_got STREQUAL PATCHED" "configuring again changed the tree")

# A checkout with CRLF line endings is patched, and is seen as patched the next time.
make_original("${WORK}/crlf")
foreach(_path IN LISTS FILES)
    if(EXISTS "${WORK}/crlf/${_path}")
        file(READ "${WORK}/crlf/${_path}" _text)
        string(REPLACE "\n" "\r\n" _text "${_text}")
        file(WRITE "${WORK}/crlf/${_path}" "${_text}")
    endif()
endforeach()
run_driver("${WORK}/crlf" _result _output -DGIT_EXECUTABLE=${GIT_EXECUTABLE})
expect("_result EQUAL 0" "a CRLF tree was not patched:\n${_output}")
digest("${WORK}/crlf" TRUE _got)
expect("_got STREQUAL PATCHED" "a CRLF tree differs from the patched tree")
run_driver("${WORK}/crlf" _result _output -DGIT_EXECUTABLE=${GIT_EXECUTABLE})
expect("_result EQUAL 0 AND _output MATCHES \"is applied\"" "a patched CRLF tree was not seen as patched:\n${_output}")

# A tree with changes of its own where the patch goes stops the configure, untouched.
make_original("${WORK}/conflict")
file(READ "${WORK}/conflict/src/agent.c" _text)
string(REPLACE "int agent_bookkeeping(" "int agent_bookkeeping_changed(" _changed "${_text}")
expect("NOT _changed STREQUAL _text" "the conflict case found nothing to change in src/agent.c")
file(WRITE "${WORK}/conflict/src/agent.c" "${_changed}")
digest("${WORK}/conflict" FALSE _before)
run_driver("${WORK}/conflict" _result _output -DGIT_EXECUTABLE=${GIT_EXECUTABLE})
expect("NOT _result EQUAL 0" "a tree with other changes was configured")
expect("_output MATCHES \"does not apply\" AND _output MATCHES \"patches/README.md\"" "unclear failure:\n${_output}")
digest("${WORK}/conflict" FALSE _got)
expect("_got STREQUAL _before" "a failed patch changed the tree")

# A tree without a .git of its own, inside another repository, is patched by its own paths.
make_original("${WORK}/outer/deps/inner")
digest("${WORK}/outer/deps/inner" FALSE _got)
expect("_got STREQUAL ORIGINAL" "the copy inside another repository is not the original")
execute_process(COMMAND "${GIT_EXECUTABLE}" init -q "${WORK}/outer" RESULT_VARIABLE _result)
expect("_result EQUAL 0" "git init failed")
run_driver("${WORK}/outer/deps/inner" _result _output -DGIT_EXECUTABLE=${GIT_EXECUTABLE})
expect("_result EQUAL 0" "a tree inside another repository was not patched:\n${_output}")
digest("${WORK}/outer/deps/inner" FALSE _got)
expect("_got STREQUAL PATCHED" "a tree inside another repository was not patched")

# A copy of a checkout, as a deploy makes one, keeps the submodule's .git file, which points at nothing there.
make_original("${WORK}/copy")
file(WRITE "${WORK}/copy/.git" "gitdir: ../../.git/modules/deps/libjuice\n")
run_driver("${WORK}/copy" _result _output -DGIT_EXECUTABLE=${GIT_EXECUTABLE})
expect("_result EQUAL 0" "a copy whose .git points at nothing was not patched:\n${_output}")
digest("${WORK}/copy" FALSE _got)
expect("_got STREQUAL PATCHED" "a copy whose .git points at nothing was not patched")

# A tree that is a repository of its own, as the submodule checkout is, is patched by its own paths.
make_original("${WORK}/own")
execute_process(COMMAND "${GIT_EXECUTABLE}" init -q "${WORK}/own" RESULT_VARIABLE _result)
expect("_result EQUAL 0" "git init failed")
run_driver("${WORK}/own" _result _output -DGIT_EXECUTABLE=${GIT_EXECUTABLE})
expect("_result EQUAL 0" "a tree that is a repository was not patched:\n${_output}")
digest("${WORK}/own" FALSE _got)
expect("_got STREQUAL PATCHED" "a tree that is a repository was not patched")

# git's variables naming the repository around the tree, as in a git hook, change neither where the patch goes
# nor where the module's own repository is made.
make_original("${WORK}/outer/hook")
execute_process(
    COMMAND "${CMAKE_COMMAND}" -E env "GIT_DIR=${WORK}/outer/.git" "GIT_WORK_TREE=${WORK}/outer"
            "${CMAKE_COMMAND}" -DTREE=${WORK}/outer/hook -DGIT_EXECUTABLE=${GIT_EXECUTABLE}
            -DDIRECTGATE_PATCHES_GIT_DIR=${WORK}/git-hook -P "${WORK}/driver.cmake"
    RESULT_VARIABLE _result
    OUTPUT_VARIABLE _output
    ERROR_VARIABLE _output)
expect("_result EQUAL 0" "a tree configured from a git hook was not patched:\n${_output}")
digest("${WORK}/outer/hook" FALSE _got)
expect("_got STREQUAL PATCHED" "a tree configured from a git hook was not patched")
expect("EXISTS \"${WORK}/git-hook/HEAD\"" "a configure from a git hook made its repository elsewhere")

# Without git the configure stops and says why.
make_original("${WORK}/nogit")
run_driver("${WORK}/nogit" _result _output -DGIT_EXECUTABLE=${WORK}/no-such-git)
expect("NOT _result EQUAL 0 AND _output MATCHES \"git is required\"" "a missing git was not reported:\n${_output}")

# A configure waits while another one holds the lock: it does not touch the tree, however long it is given. The
# timeout only ends the wait, so a slow machine cannot change the outcome.
make_original("${WORK}/locked")
file(LOCK "${PATCHES}/.lock" RESULT_VARIABLE _lock)
expect("_lock EQUAL 0" "could not take the lock: ${_lock}")
execute_process(
    COMMAND "${CMAKE_COMMAND}" -DTREE=${WORK}/locked -DGIT_EXECUTABLE=${GIT_EXECUTABLE} -P "${WORK}/driver.cmake"
    TIMEOUT 5
    RESULT_VARIABLE _result
    OUTPUT_VARIABLE _output
    ERROR_VARIABLE _output)
file(LOCK "${PATCHES}/.lock" RELEASE)
expect("NOT _result EQUAL 0" "a configure did not wait for the lock:\n${_output}")
digest("${WORK}/locked" FALSE _got)
expect("_got STREQUAL ORIGINAL" "a configure patched the tree while another one held the lock")

# Two configures at once patch the tree once: the second finds the patch the first applied. They run as a
# pipeline, the only way CMake starts two processes together, so the first must write nothing to the second.
make_original("${WORK}/twice")
execute_process(
    COMMAND "${CMAKE_COMMAND}" --log-level=NOTICE -DTREE=${WORK}/twice -DGIT_EXECUTABLE=${GIT_EXECUTABLE}
            -P "${WORK}/driver.cmake"
    COMMAND "${CMAKE_COMMAND}" -DTREE=${WORK}/twice -DGIT_EXECUTABLE=${GIT_EXECUTABLE} -P "${WORK}/driver.cmake"
    RESULTS_VARIABLE _results
    OUTPUT_VARIABLE _output
    ERROR_VARIABLE _output)
expect("_results STREQUAL \"0;0\"" "two configures at once failed (${_results}):\n${_output}")
digest("${WORK}/twice" FALSE _got)
expect("_got STREQUAL PATCHED" "two configures at once left another tree than the patched one")

message(STATUS "patches_smoke: OK")
