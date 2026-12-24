# Smoke tests, registered with CTest. Enabled from the top level via
# -DDIRECTGATE_BUILD_TESTS=ON (tests/run-smoke.sh does this for you).
#
# Every test links the xcommon static library, which carries libxutils,
# libdatachannel (+ its static deps) and OpenSSL as transitive usage
# requirements, so the test binaries link exactly like the real components.
# The test sources include project headers by repo-root-relative path
# (e.g. #include "src/agent/config.h"), so the repo root is on the include path.

# directgate_smoke(<name> [extra .c sources ...])
function(directgate_smoke name)
    add_executable(${name} "${CMAKE_CURRENT_SOURCE_DIR}/${name}.c" ${ARGN})
    # Agent sources include their neighbour headers by bare name; keep both the
    # agent root (session.h, openh264.h, ...) and the desktop module directory
    # (desktop.h, priv.h) searchable, matching the agent binary's include path.
    target_include_directories(${name} PRIVATE "${CMAKE_SOURCE_DIR}" "${AGENT_DIR}" "${AGENT_DIR}/desktop")
    target_link_libraries(${name} PRIVATE xcommon)
    if(UTIL_LIBRARY)
        target_link_libraries(${name} PRIVATE ${UTIL_LIBRARY})
    endif()
    add_test(NAME ${name} COMMAND ${name})
    # A smoke test that blocks must fail, not burn a CI runner. The cap is far
    # above the slowest test (the enrollment retry backoff, ~3s) so it can only
    # trip on a genuine hang.
    set_tests_properties(${name} PROPERTIES TIMEOUT 120)
endfunction()

# Targets that compile session.c / directgate.c pull in the desktop module,
# which needs the same platform sources and libraries as the agent binary
# (see the matching block in the top-level CMakeLists).
function(directgate_smoke_desktop name)
    if(APPLE)
        target_sources(${name} PRIVATE
            ${AGENT_DIR}/desktop/desktop_mac.m
            ${AGENT_DIR}/desktop/opus.c
            ${AGENT_DIR}/desktop/audio.c
            ${AGENT_DIR}/desktop/audio_mac.m)
        set_source_files_properties(${AGENT_DIR}/desktop/desktop_mac.m ${AGENT_DIR}/desktop/audio_mac.m
            PROPERTIES COMPILE_OPTIONS "-fobjc-arc")
        target_link_libraries(${name} PRIVATE
            "-framework ApplicationServices"
            "-framework Carbon"
            "-framework Foundation"
            "-framework CoreMedia"
            "-framework CoreVideo"
            "-framework CoreGraphics"
            "-framework VideoToolbox"
            "-framework ScreenCaptureKit")
    elseif(UNIX)
        # Deliberately built without DIRECTGATE_HAVE_HWENC/hwenc.c: this is the
        # configuration a host without libavcodec headers gets, so the smoke
        # tests keep the software-only fallback path compiling and passing.
        target_sources(${name} PRIVATE
            ${AGENT_DIR}/desktop/desktop_linux.c
            ${AGENT_DIR}/desktop/openh264.c
            ${AGENT_DIR}/yuv.c
            ${AGENT_DIR}/desktop/opus.c
            ${AGENT_DIR}/desktop/audio.c
            ${AGENT_DIR}/desktop/audio_linux.c)
        target_include_directories(${name} PRIVATE ${X11_INCLUDE_DIR} ${AGENT_DIR}/openh264)
        target_link_libraries(${name} PRIVATE ${X11_LIBRARIES} ${CMAKE_DL_LIBS} Xrandr Xext)
    endif()
endfunction()

# Tests that only need libxcommon.
foreach(test
        base64_smoke
        collections_smoke
        common_utils_smoke
        common_prompt_smoke
        protocol_smoke
        protocol_route_smoke
        crypto_smoke
        e2e_ccwin_smoke
        srp_smoke
        srp_guards_smoke
        transfer_smoke
        transfer_bounds_smoke
        transfer_failure_smoke
        webrtc_config_smoke
        webrtc_lifecycle_smoke
        webrtc_peer_smoke
        webrtc_order_smoke
        webrtc_media_smoke
        webrtc_queue_smoke
        webrtc_static_smoke
        webrtc_guards_smoke
        webrtc_route_smoke
        webrtc_rtcp_smoke
        webrtc_audio_smoke
        api_invalid_role_smoke
        keyauth_smoke
        keyauth_client_smoke
        files_static_smoke
        auth_logger_smoke
        log_privpath_smoke
        hash_vectors_smoke
        json_smoke
        json_limits_smoke
        proto_crypt_smoke
        protocol_builders_smoke
        siv_smoke
        sockpair_events_smoke
        sock_timeout_smoke
        str_buf_smoke
        xutils_bounds_smoke
        websock_frame_smoke
        websock_entropy_smoke
        term_priv_smoke
        term_io_smoke
        common_guards_smoke)
    directgate_smoke(${test})
endforeach()

# Out-of-memory sweep over the per-message paths. The linker wraps the allocator for the agent's and
# libxutils' code, so only toolchains with --wrap build it.
if(UNIX AND NOT APPLE)
    directgate_smoke(alloc_fail_smoke ${CLIENT_DIR}/login.c ${CLIENT_DIR}/webapi.c)
    target_link_options(alloc_fail_smoke PRIVATE
        -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=free -Wl,--wrap=strdup)
endif()

# The SHA-256 a file transfer carries and checks, over every size a block hash cares about. Where the linker can
# wrap OpenSSL's digest calls it also fails each one, and counts the contexts transfers take and give back.
directgate_smoke(transfer_digest_smoke)
if(UNIX AND NOT APPLE)
    target_compile_definitions(transfer_digest_smoke PRIVATE DIRECTGATE_TEST_EVP_WRAP)
    target_link_options(transfer_digest_smoke PRIVATE
        -Wl,--wrap=EVP_MD_CTX_new -Wl,--wrap=EVP_MD_CTX_free -Wl,--wrap=EVP_DigestInit_ex
        -Wl,--wrap=EVP_DigestUpdate -Wl,--wrap=EVP_DigestFinal_ex)
endif()

# Out-of-memory sweep over OpenSSL's own allocations, which the linker wrap above cannot reach.
directgate_smoke(openssl_alloc_smoke)
set_tests_properties(openssl_alloc_smoke PROPERTIES TIMEOUT 300)

# The trust store fallbacks, in a child with private user and mount namespaces.
directgate_smoke(trust_store_smoke)
set_tests_properties(trust_store_smoke PROPERTIES SKIP_RETURN_CODE 77)

# The peer round trip also executes the unmodified libdatachannel dependency.
# Keep it in the default suite and separately selectable for sanitizer reports.
set_tests_properties(webrtc_peer_smoke webrtc_order_smoke webrtc_media_smoke PROPERTIES LABELS "external-webrtc")

# libjuice's NAT rebinding tests against the libjuice the agent links, which carries patches/libjuice. The test
# source is libjuice's own and keeps its own warnings to itself.
set(_dg_juice_rebinding_test "${DATACHANNEL_DIR}/deps/libjuice/test/rebinding.c")
add_executable(juice_rebinding_smoke juice_rebinding_smoke.c "${_dg_juice_rebinding_test}")
target_include_directories(juice_rebinding_smoke PRIVATE
    "${DATACHANNEL_DIR}/deps/libjuice/include/juice"
    "${DATACHANNEL_DIR}/deps/libjuice/src")
target_compile_definitions(juice_rebinding_smoke PRIVATE JUICE_STATIC)
target_link_libraries(juice_rebinding_smoke PRIVATE juice-static)
set_source_files_properties("${_dg_juice_rebinding_test}" PROPERTIES COMPILE_OPTIONS "-w")
add_test(NAME juice_rebinding_smoke COMMAND juice_rebinding_smoke)
set_tests_properties(juice_rebinding_smoke PROPERTIES TIMEOUT 180 LABELS "external-webrtc")

# The same for its test of the order in which the NATs of the two sides are opened. It looks into the agent's
# structures, whose size depends on what libjuice was compiled with.
set(_dg_juice_opening_test "${DATACHANNEL_DIR}/deps/libjuice/test/opening.c")
add_executable(juice_opening_smoke juice_opening_smoke.c "${_dg_juice_opening_test}")
target_include_directories(juice_opening_smoke PRIVATE
    "${DATACHANNEL_DIR}/deps/libjuice/include"
    "${DATACHANNEL_DIR}/deps/libjuice/include/juice"
    "${DATACHANNEL_DIR}/deps/libjuice/src")
target_compile_definitions(juice_opening_smoke PRIVATE $<TARGET_PROPERTY:juice-static,COMPILE_DEFINITIONS>)
target_link_libraries(juice_opening_smoke PRIVATE juice-static)
set_source_files_properties("${_dg_juice_opening_test}" PROPERTIES COMPILE_OPTIONS "-w")
add_test(NAME juice_opening_smoke COMMAND juice_opening_smoke)
set_tests_properties(juice_opening_smoke PROPERTIES TIMEOUT 180 LABELS "external-webrtc")

# The configure-time patching itself (cmake/patches.cmake), run as a CMake script. Valgrind would only be
# looking at CMake, so its lane leaves "script" tests out.
add_test(NAME patches_smoke COMMAND "${CMAKE_COMMAND}"
    "-DDIRECTGATE_SOURCE_DIR=${CMAKE_SOURCE_DIR}"
    "-DDIRECTGATE_WORK_DIR=${CMAKE_CURRENT_BINARY_DIR}/patches_smoke"
    "-DGIT_EXECUTABLE=${GIT_EXECUTABLE}"
    -P "${CMAKE_CURRENT_SOURCE_DIR}/patches_smoke.cmake")
set_tests_properties(patches_smoke PROPERTIES TIMEOUT 120 LABELS "script")

# OpenSSL 3 exposes AES-SIV through EVP. When available, use it as an
# independent differential oracle for the bundled portable implementation.
if(OPENSSL_VERSION VERSION_GREATER_EQUAL "3.0")
    directgate_smoke(crypto_siv_openssl_smoke)

    # The agent's own SIV wrappers, both backends against each other.
    directgate_smoke(siv_backends_smoke)
    set_tests_properties(siv_backends_smoke PROPERTIES SKIP_RETURN_CODE 77)
endif()

# Agent tests that also compile specific agent sources.
directgate_smoke(enroll_smoke        ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c ${AGENT_DIR}/enroll.c)
directgate_smoke(enroll_edge_smoke   ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c ${AGENT_DIR}/enroll.c)
directgate_smoke(enroll_transport_smoke ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c ${AGENT_DIR}/enroll.c)
directgate_smoke(enroll_api_smoke    ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c ${AGENT_DIR}/enroll.c)
directgate_smoke(enroll_guards_smoke ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c)
set_tests_properties(enroll_api_smoke PROPERTIES SKIP_RETURN_CODE 77)
directgate_smoke(add_key_smoke       ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c ${AGENT_DIR}/enroll.c)
directgate_smoke(config_smoke        ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c ${AGENT_DIR}/enroll.c)
directgate_smoke(fwdpolicy_smoke     ${AGENT_DIR}/fwdpolicy.c)
directgate_smoke(config_extra_smoke  ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c ${AGENT_DIR}/enroll.c)
directgate_smoke(config_args_smoke   ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c ${AGENT_DIR}/enroll.c)
directgate_smoke(keyfile_apply_smoke ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c ${AGENT_DIR}/enroll.c)
directgate_smoke(keymgr_smoke        ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c ${AGENT_DIR}/enroll.c ${AGENT_DIR}/keymgr.c)
set_tests_properties(keymgr_smoke PROPERTIES SKIP_RETURN_CODE 77)
directgate_smoke(search_smoke        ${AGENT_DIR}/search.c ${AGENT_DIR}/files.c)
directgate_smoke(search_criteria_smoke)
directgate_smoke(yuv_smoke   ${AGENT_DIR}/yuv.c)
directgate_smoke(yuv_scalar_smoke ${AGENT_DIR}/yuv.c)
target_compile_definitions(yuv_scalar_smoke PRIVATE DIRECTGATE_YUV_SCALAR=1)
# Where the linker can wrap malloc, both also check the scaler without its working memory.
if(UNIX AND NOT APPLE)
    foreach(_yuv_test yuv_smoke yuv_scalar_smoke)
        target_link_options(${_yuv_test} PRIVATE -Wl,--wrap=malloc)
        target_compile_definitions(${_yuv_test} PRIVATE YUV_SMOKE_WRAP_MALLOC=1)
    endforeach()
endif()
if(UNIX AND NOT APPLE)
    directgate_smoke(thread_failure_smoke)
    directgate_smoke(api_worker_failure_smoke)
    directgate_smoke(audio_linux_smoke)
    directgate_smoke(audio_lifecycle_smoke)
    target_link_libraries(audio_linux_smoke PRIVATE ${CMAKE_DL_LIBS})
    directgate_smoke(audio_linux_connection_smoke)
    target_link_libraries(audio_linux_connection_smoke PRIVATE ${CMAKE_DL_LIBS})
    # Leave room for libpulse's first-use initialization under Valgrind. The
    # backend's handshake deadline is still 3s; the test must also bound hangs.
    set_tests_properties(audio_linux_connection_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 30)

    # The real agent binary against a relay and an enrollment API played by the
    # test over TLS: startup refresh, WSS connect, SRP login, a shell, a dropped
    # relay, a confirmed revocation and a clean SIGTERM exit.
    directgate_smoke(agent_e2e_smoke)
    target_compile_definitions(agent_e2e_smoke PRIVATE DIRECTGATE_AGENT_BIN="$<TARGET_FILE:directgate>")
    add_dependencies(agent_e2e_smoke directgate)
    set_tests_properties(agent_e2e_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 180 LABELS "e2e")

    # The agent's own command line on a pseudo terminal - pairing, a password
    # change, an identity rotation - against an enrollment API over TLS.
    directgate_smoke(agent_cli_smoke)
    target_compile_definitions(agent_cli_smoke PRIVATE DIRECTGATE_AGENT_BIN="$<TARGET_FILE:directgate>")
    add_dependencies(agent_cli_smoke directgate)
    set_tests_properties(agent_cli_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120 LABELS "e2e")

    # dg on a pseudo terminal against an API and a relay-plus-host played by the
    # test over TLS: device list, relay envelope, password prompt, SRP login, shell
    # I/O both ways, a window resize, a keepalive and a clean exit.
    directgate_smoke(client_e2e_smoke)
    target_compile_definitions(client_e2e_smoke PRIVATE DIRECTGATE_CLIENT_BIN="$<TARGET_FILE:dg>")
    add_dependencies(client_e2e_smoke dg)

    # Preloaded into dg for the downloads that land on a file system without hard links
    add_library(shim_no_hardlinks MODULE shim_no_hardlinks.c)
    target_compile_definitions(client_e2e_smoke PRIVATE DIRECTGATE_NO_HARDLINKS_SHIM="$<TARGET_FILE:shim_no_hardlinks>")
    add_dependencies(client_e2e_smoke shim_no_hardlinks)
    set_tests_properties(client_e2e_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120 LABELS "e2e")

    # The same host and API, for the operations on its files: listed, copied both ways, moved and removed
    add_test(NAME client_remote_e2e_smoke COMMAND client_e2e_smoke remote)
    set_tests_properties(client_remote_e2e_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120 LABELS "e2e")

    # The same host and API, with workers: operations on the connections they keep open, then how those are
    # opened and lost, and how they are found whatever the device is called
    add_test(NAME client_workers_e2e_smoke COMMAND client_e2e_smoke workers)
    add_test(NAME client_workers_ends_e2e_smoke COMMAND client_e2e_smoke workers-ends)
    add_test(NAME client_workers_names_e2e_smoke COMMAND client_e2e_smoke workers-names)
    set_tests_properties(client_workers_e2e_smoke client_workers_ends_e2e_smoke client_workers_names_e2e_smoke PROPERTIES
        SKIP_RETURN_CODE 77 TIMEOUT 120 LABELS "e2e")

    # One kept on the relay, the device's channel coming up only later: the offers it makes again while idle, and its
    # move to the channel. It waits out the channel's first try and the next offer's turn: a longer limit.
    add_test(NAME client_workers_move_e2e_smoke COMMAND client_e2e_smoke workers-move)
    set_tests_properties(client_workers_move_e2e_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 240 LABELS "e2e")

    # The same host, forwarding a port with the agent's own tunnel code: over the data channel, over the relay, and a
    # channel lost while bytes flow, after which the forward signs in again on the port it had
    add_test(NAME client_forward_e2e_smoke COMMAND client_e2e_smoke forward)
    set_tests_properties(client_forward_e2e_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120 LABELS "e2e")

    # The same host, fed a stdin no event loop takes: a file, /dev/null, a directory, /dev/zero and a descriptor with
    # nothing to read yet, by a terminal, a command and a session
    add_test(NAME client_stdin_e2e_smoke COMMAND client_e2e_smoke stdin)
    set_tests_properties(client_stdin_e2e_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 120 LABELS "e2e")

    # The same host, dropping the relay link under a session that went direct: kept over its data channel and resumed
    # on a new link, refused, or ended by a host that keeps nothing; a forward resumed with its connections open, or
    # signed in again with its password or its key
    add_test(NAME client_resilience_e2e_smoke COMMAND client_e2e_smoke resilience)
    set_tests_properties(client_resilience_e2e_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 180 LABELS "e2e")

    directgate_smoke(openh264_smoke ${AGENT_DIR}/desktop/openh264.c)
    target_include_directories(openh264_smoke PRIVATE ${AGENT_DIR}/openh264)
    target_link_libraries(openh264_smoke PRIVATE ${CMAKE_DL_LIBS})
    set_tests_properties(openh264_smoke PROPERTIES SKIP_RETURN_CODE 77)

    # The same wrapper against a stand-in loaded by path, for the libraries and
    # the frames a working OpenH264 never produces.
    add_library(fake_openh264 MODULE fake_openh264.c)
    target_include_directories(fake_openh264 PRIVATE ${AGENT_DIR}/openh264)
    directgate_smoke(openh264_fake_smoke ${AGENT_DIR}/desktop/openh264.c)
    target_include_directories(openh264_fake_smoke PRIVATE ${AGENT_DIR}/openh264)
    target_compile_definitions(openh264_fake_smoke PRIVATE FAKE_OPENH264_PATH="$<TARGET_FILE:fake_openh264>")
    target_link_libraries(openh264_fake_smoke PRIVATE ${CMAKE_DL_LIBS})
    add_dependencies(openh264_fake_smoke fake_openh264)

    # Opus encoder wrapper: skips (77) when libopus is absent, like openh264.
    directgate_smoke(opus_smoke ${AGENT_DIR}/desktop/opus.c)
    target_link_libraries(opus_smoke PRIVATE ${CMAKE_DL_LIBS} m)
    set_tests_properties(opus_smoke PROPERTIES SKIP_RETURN_CODE 77)

    # Multi-ABI GPU encoder selection, registered only when the build actually
    # produced per-major variants (DIRECTGATE_HWENC_HEADERS - the package
    # images always do). Links the same object libraries the agent does, so it
    # exercises the real dispatch against this host's libavcodec rather than a
    # stand-in.
    if(DIRECTGATE_HWENC_ABIS)
        directgate_smoke(hwenc_abi_smoke ${AGENT_DIR}/desktop/hwenc_abi.c)
        target_compile_definitions(hwenc_abi_smoke PRIVATE DIRECTGATE_HAVE_HWENC=1)
        target_link_libraries(hwenc_abi_smoke PRIVATE ${CMAKE_DL_LIBS})

        foreach(_dg_abi IN LISTS DIRECTGATE_HWENC_ABIS)
            target_sources(hwenc_abi_smoke PRIVATE $<TARGET_OBJECTS:directgate_hwenc_${_dg_abi}>)
            target_compile_definitions(hwenc_abi_smoke PRIVATE DIRECTGATE_HWENC_HAS_${_dg_abi}=1)
        endforeach()

        set_tests_properties(hwenc_abi_smoke PROPERTIES SKIP_RETURN_CODE 77)
    endif()

    # The GPU encoder itself, against this host's libavcodec and hardware. Only
    # for the single-ABI build (system headers): the multi-ABI package build has
    # hwenc_abi_smoke above. Skips (77) without libavcodec or a usable GPU.
    if(NOT DIRECTGATE_HWENC_ABIS AND LIBAV_FOUND)
        directgate_smoke(hwenc_smoke ${AGENT_DIR}/desktop/hwenc.c)
        target_compile_definitions(hwenc_smoke PRIVATE DIRECTGATE_HAVE_HWENC=1)
        target_include_directories(hwenc_smoke PRIVATE ${LIBAV_INCLUDE_DIRS})
        target_link_libraries(hwenc_smoke PRIVATE ${CMAKE_DL_LIBS})
        if(LIBAVFILTER_FOUND)
            target_compile_definitions(hwenc_smoke PRIVATE DIRECTGATE_HWENC_HAS_FILTER=1)
            target_include_directories(hwenc_smoke PRIVATE ${LIBAVFILTER_INCLUDE_DIRS})
        endif()
        # Real GPU drivers hold frames and state for the life of the process -
        # NVIDIA's CUDA and VAAPI stack from code with no symbols, so no leak
        # suppression can name it. Memory errors are still caught under ASan;
        # only the leak report is off, for this one test. Run with
        # LIBVA_DRIVER_NAME=iHD DIRECTGATE_HWENC_ENCODER=h264_vaapi to see the
        # agent's own encoder path leak-free.
        set_tests_properties(hwenc_smoke PROPERTIES SKIP_RETURN_CODE 77 LABELS "gpu"
            ENVIRONMENT "ASAN_OPTIONS=detect_leaks=0:halt_on_error=1:strict_string_checks=1")

        # The same encoder against stand-ins for libavcodec and libavutil under
        # this build's sonames, so every path runs where there is no GPU - and,
        # with libavfilter's headers, the Wayland zero-copy chain as well.
        string(REGEX MATCH "^[0-9]+" _dg_avcodec_major "${LIBAV_libavcodec_VERSION}")
        string(REGEX MATCH "^[0-9]+" _dg_avutil_major "${LIBAV_libavutil_VERSION}")
        add_library(fake_avutil SHARED fake_libavutil.c)
        add_library(fake_avcodec SHARED fake_libavcodec.c)
        set_target_properties(fake_avutil PROPERTIES OUTPUT_NAME avutil SOVERSION ${_dg_avutil_major}
            LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/fake_libav")
        set_target_properties(fake_avcodec PROPERTIES OUTPUT_NAME avcodec SOVERSION ${_dg_avcodec_major}
            LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/fake_libav")
        target_include_directories(fake_avutil SYSTEM PRIVATE ${LIBAV_INCLUDE_DIRS})
        target_include_directories(fake_avcodec SYSTEM PRIVATE ${LIBAV_INCLUDE_DIRS})
        target_link_libraries(fake_avutil PRIVATE Threads::Threads)
        target_link_libraries(fake_avcodec PRIVATE fake_avutil)

        directgate_smoke(hwenc_fake_smoke ${AGENT_DIR}/desktop/hwenc.c)
        target_compile_definitions(hwenc_fake_smoke PRIVATE DIRECTGATE_HAVE_HWENC=1)
        target_include_directories(hwenc_fake_smoke PRIVATE ${LIBAV_INCLUDE_DIRS})
        target_link_libraries(hwenc_fake_smoke PRIVATE fake_avcodec fake_avutil ${CMAKE_DL_LIBS})

        if(LIBAVFILTER_FOUND)
            string(REGEX MATCH "^[0-9]+" _dg_avfilter_major "${LIBAVFILTER_VERSION}")
            add_library(fake_avfilter SHARED fake_libavfilter.c)
            set_target_properties(fake_avfilter PROPERTIES OUTPUT_NAME avfilter SOVERSION ${_dg_avfilter_major}
                LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/fake_libav")
            target_include_directories(fake_avfilter SYSTEM PRIVATE ${LIBAV_INCLUDE_DIRS} ${LIBAVFILTER_INCLUDE_DIRS})
            target_link_libraries(fake_avfilter PRIVATE fake_avutil)

            target_compile_definitions(hwenc_fake_smoke PRIVATE DIRECTGATE_HWENC_HAS_FILTER=1)
            target_include_directories(hwenc_fake_smoke PRIVATE ${LIBAVFILTER_INCLUDE_DIRS})
            target_link_libraries(hwenc_fake_smoke PRIVATE fake_avfilter)
        endif()
    endif()

    # Compiles the X11 input unit directly (like files_static_smoke) to test
    # the browser-key -> keysym mapping; needs Xlib but no running X server.
    directgate_smoke(desktop_input_smoke)
    target_include_directories(desktop_input_smoke PRIVATE ${X11_INCLUDE_DIR})
    target_link_libraries(desktop_input_smoke PRIVATE ${X11_LIBRARIES} ${CMAKE_DL_LIBS})

    directgate_smoke(desktop_wheel_smoke)
    target_include_directories(desktop_wheel_smoke PRIVATE ${X11_INCLUDE_DIR})
    target_link_libraries(desktop_wheel_smoke PRIVATE ${X11_LIBRARIES} ${CMAKE_DL_LIBS})

    # Exercise the Wayland input branch even on X11-only CI runners. The
    # portal boundary is stubbed, so no compositor or PipeWire is needed.
    directgate_smoke(wayland_input_smoke)
    target_compile_definitions(wayland_input_smoke PRIVATE DIRECTGATE_DESKTOP_HAS_WAYLAND=1)
    target_include_directories(wayland_input_smoke PRIVATE ${X11_INCLUDE_DIR})
    target_link_libraries(wayland_input_smoke PRIVATE ${X11_LIBRARIES} ${CMAKE_DL_LIBS})

    if(DBUS_FOUND)
        # Serialize actual portal messages, without connecting to a desktop.
        directgate_smoke(wayland_portal_smoke ${AGENT_DIR}/desktop/wayland_wlr.c)
        target_compile_definitions(wayland_portal_smoke PRIVATE DIRECTGATE_DESKTOP_HAS_WAYLAND=1)
        target_include_directories(wayland_portal_smoke SYSTEM PRIVATE ${DBUS_INCLUDE_DIRS})
        target_link_libraries(wayland_portal_smoke PRIVATE ${DBUS_LIBRARIES} ${CMAKE_DL_LIBS})

        # The same client against a fake portal on a private dbus-daemon: the
        # whole handshake, input and every refusal a real portal can give.
        # Skips (77) where there is no dbus-daemon to start.
        directgate_smoke(wayland_portal_bus_smoke ${AGENT_DIR}/desktop/wayland_portal.c ${AGENT_DIR}/desktop/wayland_wlr.c)
        target_compile_definitions(wayland_portal_bus_smoke PRIVATE DIRECTGATE_DESKTOP_HAS_WAYLAND=1)
        target_include_directories(wayland_portal_bus_smoke SYSTEM PRIVATE ${DBUS_INCLUDE_DIRS})
        target_link_libraries(wayland_portal_bus_smoke PRIVATE ${DBUS_LIBRARIES} ${CMAKE_DL_LIBS} Threads::Threads)
        set_tests_properties(wayland_portal_bus_smoke PROPERTIES SKIP_RETURN_CODE 77)

        # The wlroots backend - what runs on Raspberry Pi OS, labwc, Wayfire and
        # sway, whose portal has no RemoteDesktop - against a real compositor
        # started headless: capture, damage pacing, pointer, keyboard, lent keys
        # for other scripts, and the compositor going away. Includes
        # wayland_wlr.c itself. Skips (77) without labwc or sway; point
        # DIRECTGATE_WLR_COMPOSITOR at one that is not on the PATH.
        directgate_smoke(wayland_wlr_smoke ${AGENT_DIR}/desktop/wayland_portal.c)
        target_compile_definitions(wayland_wlr_smoke PRIVATE DIRECTGATE_DESKTOP_HAS_WAYLAND=1)
        target_include_directories(wayland_wlr_smoke SYSTEM PRIVATE ${DBUS_INCLUDE_DIRS})
        target_link_libraries(wayland_wlr_smoke PRIVATE ${CMAKE_DL_LIBS} Threads::Threads)
        set_tests_properties(wayland_wlr_smoke PROPERTIES SKIP_RETURN_CODE 77)
    endif()

    if(PIPEWIRE_FOUND)
        # A stand-in for libpipewire-0.3 under its own soname, linked into the
        # tests so the agent's dlopen() finds it already loaded and never a
        # PipeWire that is installed. The partial build lacks an entry point.
        foreach(_dg_fake_pw fake_pipewire fake_pipewire_partial)
            add_library(${_dg_fake_pw} SHARED fake_pipewire.c)
            set_target_properties(${_dg_fake_pw} PROPERTIES OUTPUT_NAME pipewire-0.3 SOVERSION 0
                LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/${_dg_fake_pw}")
            target_include_directories(${_dg_fake_pw} SYSTEM PRIVATE ${PIPEWIRE_INCLUDE_DIRS})
            target_link_libraries(${_dg_fake_pw} PRIVATE Threads::Threads)
        endforeach()
        target_compile_definitions(fake_pipewire_partial PRIVATE FAKE_PW_PARTIAL=1)

        # The PipeWire capture against the stand-in: start failures, format
        # negotiation, every buffer check, the export path and its fallbacks.
        directgate_smoke(wayland_capture_smoke ${AGENT_DIR}/desktop/wayland_capture.c)
        directgate_smoke(wayland_capture_partial_smoke ${AGENT_DIR}/desktop/wayland_capture.c)
        target_compile_definitions(wayland_capture_smoke PRIVATE DIRECTGATE_DESKTOP_HAS_WAYLAND=1)
        target_compile_definitions(wayland_capture_partial_smoke PRIVATE DIRECTGATE_DESKTOP_HAS_WAYLAND=1)
        target_include_directories(wayland_capture_smoke SYSTEM PRIVATE ${PIPEWIRE_INCLUDE_DIRS})
        target_include_directories(wayland_capture_partial_smoke SYSTEM PRIVATE ${PIPEWIRE_INCLUDE_DIRS})
        target_link_libraries(wayland_capture_smoke PRIVATE fake_pipewire Threads::Threads)
        target_link_libraries(wayland_capture_partial_smoke PRIVATE fake_pipewire_partial)

        # The Wayland source - remembered permission, setup, frame slot and
        # screen switching - with the portal played by wayland_portal_stub.h.
        directgate_smoke(wayland_source_smoke
            ${AGENT_DIR}/desktop/desktop_wayland.c
            ${AGENT_DIR}/desktop/wayland_capture.c
            ${AGENT_DIR}/yuv.c)
        target_compile_definitions(wayland_source_smoke PRIVATE DIRECTGATE_DESKTOP_HAS_WAYLAND=1)
        target_include_directories(wayland_source_smoke SYSTEM PRIVATE ${PIPEWIRE_INCLUDE_DIRS})
        target_link_libraries(wayland_source_smoke PRIVATE fake_pipewire Threads::Threads)

        # The desktop module set desktop_x11_smoke runs, built with Wayland
        # streaming and driven on a Wayland session end to end.
        directgate_smoke(desktop_wayland_smoke
            ${AGENT_DIR}/desktop/desktop.c
            ${AGENT_DIR}/desktop/display.c
            ${AGENT_DIR}/desktop/input.c
            ${AGENT_DIR}/desktop/stream.c
            ${AGENT_DIR}/desktop/desktop_wayland.c
            ${AGENT_DIR}/desktop/wayland_capture.c)
        directgate_smoke_desktop(desktop_wayland_smoke)
        target_compile_definitions(desktop_wayland_smoke PRIVATE DIRECTGATE_DESKTOP_HAS_WAYLAND=1)
        target_include_directories(desktop_wayland_smoke SYSTEM PRIVATE ${PIPEWIRE_INCLUDE_DIRS})
        target_link_libraries(desktop_wayland_smoke PRIVATE fake_pipewire Threads::Threads)

        # With the libavcodec stand-ins the same desktop also runs its GPU encoder.
        if(TARGET fake_avcodec)
            target_sources(desktop_wayland_smoke PRIVATE ${AGENT_DIR}/desktop/hwenc.c)
            target_compile_definitions(desktop_wayland_smoke PRIVATE DIRECTGATE_HAVE_HWENC=1)
            target_include_directories(desktop_wayland_smoke PRIVATE ${LIBAV_INCLUDE_DIRS})
            target_link_libraries(desktop_wayland_smoke PRIVATE fake_avcodec fake_avutil)

            # And with the libavfilter stand-in, the compositor's frames go to it without a copy.
            if(TARGET fake_avfilter)
                target_compile_definitions(desktop_wayland_smoke PRIVATE DIRECTGATE_HWENC_HAS_FILTER=1)
                target_include_directories(desktop_wayland_smoke PRIVATE ${LIBAVFILTER_INCLUDE_DIRS})
                target_link_libraries(desktop_wayland_smoke PRIVATE fake_avfilter)
            endif()
        endif()
    endif()

    # Same idea for the adaptive bitrate controller: compiles desktop.c and
    # drives the policy with synthetic receiver reports, no encoder involved.
    directgate_smoke(desktop_abr_smoke)
    target_include_directories(desktop_abr_smoke PRIVATE ${X11_INCLUDE_DIR})
    target_link_libraries(desktop_abr_smoke PRIVATE ${X11_LIBRARIES} ${CMAKE_DL_LIBS})

    # Encode geometry, presets and the monitor table, from the same desktop.c.
    directgate_smoke(desktop_frame_smoke)
    target_include_directories(desktop_frame_smoke PRIVATE ${X11_INCLUDE_DIR})
    target_link_libraries(desktop_frame_smoke PRIVATE ${X11_LIBRARIES} ${CMAKE_DL_LIBS})

    # The browser-facing desktop control channel. Links the real capture module
    # set, then keeps the pipeline on raw RGBA so no display server is needed.
    directgate_smoke(desktop_control_smoke
        ${AGENT_DIR}/desktop/desktop.c
        ${AGENT_DIR}/desktop/display.c
        ${AGENT_DIR}/desktop/input.c
        ${AGENT_DIR}/desktop/stream.c)
    directgate_smoke_desktop(desktop_control_smoke)

    # The same module set against a private Xvfb: display, capture, encoder
    # thread, RandR modes and XTest input for real. Skips without Xvfb.
    directgate_smoke(desktop_x11_smoke
        ${AGENT_DIR}/desktop/desktop.c
        ${AGENT_DIR}/desktop/display.c
        ${AGENT_DIR}/desktop/input.c
        ${AGENT_DIR}/desktop/stream.c)
    directgate_smoke_desktop(desktop_x11_smoke)
    # The test holds the frame the encoder is handed against the screen, seen through the converter call, and
    # counts the captures a lost server fails. It converts raw frames of any layout through the raw capture's hook.
    target_link_options(desktop_x11_smoke PRIVATE
        -Wl,--wrap=DirectGate_YUV_BGRAToI420
        -Wl,--wrap=XShmGetImage)
    target_compile_definitions(desktop_x11_smoke PRIVATE DIRECTGATE_TESTING)
    set_tests_properties(desktop_x11_smoke PROPERTIES SKIP_RETURN_CODE 77 TIMEOUT 180)
endif()
directgate_smoke(enroll_prompt_smoke ${AGENT_DIR}/enroll.c ${AGENT_DIR}/fwdpolicy.c)
directgate_smoke(files_smoke         ${AGENT_DIR}/files.c)
directgate_smoke(session_smoke       ${AGENT_DIR}/session.c)
target_compile_definitions(session_smoke PRIVATE DIRECTGATE_TESTING)

# Client utility tests that compile the client-only implementation files.
directgate_smoke(client_devices_smoke ${CLIENT_DIR}/devices.c ${CLIENT_DIR}/webapi.c)
directgate_smoke(client_pick_smoke    ${CLIENT_DIR}/devices.c ${CLIENT_DIR}/webapi.c)
directgate_smoke(client_config_smoke  ${CLIENT_DIR}/config.c ${CLIENT_DIR}/devices.c ${CLIENT_DIR}/remote.c
    ${CLIENT_DIR}/forward.c ${CLIENT_DIR}/tree.c ${CLIENT_DIR}/webapi.c)
directgate_smoke(client_login_smoke   ${CLIENT_DIR}/login.c ${CLIENT_DIR}/webapi.c)
directgate_smoke(client_login_guards_smoke ${CLIENT_DIR}/webapi.c)
directgate_smoke(client_relay_smoke   ${CLIENT_DIR}/relay.c ${CLIENT_DIR}/webapi.c)
directgate_smoke(client_relink_smoke  ${CLIENT_DIR}/relink.c ${CLIENT_DIR}/relay.c ${CLIENT_DIR}/login.c ${CLIENT_DIR}/webapi.c)
directgate_smoke(client_webapi_smoke)
directgate_smoke(client_mcp_smoke     ${CLIENT_DIR}/mcp.c)

# Compiles client.c itself (its main renamed away) to drive the static terminal I/O and inbound message gate,
# and everything dg refuses.
if(NOT WIN32)
    directgate_smoke(client_io_smoke ${CLIENT_DIR}/config.c ${CLIENT_DIR}/devices.c ${CLIENT_DIR}/login.c
        ${CLIENT_DIR}/relay.c ${CLIENT_DIR}/remote.c ${CLIENT_DIR}/forward.c ${CLIENT_DIR}/tree.c ${CLIENT_DIR}/mcp.c
        ${CLIENT_DIR}/worker.c ${CLIENT_DIR}/webapi.c ${CLIENT_DIR}/channel.c ${CLIENT_DIR}/relink.c)
    directgate_smoke(client_guards_smoke ${CLIENT_DIR}/config.c ${CLIENT_DIR}/devices.c ${CLIENT_DIR}/login.c
        ${CLIENT_DIR}/relay.c ${CLIENT_DIR}/remote.c ${CLIENT_DIR}/forward.c ${CLIENT_DIR}/tree.c ${CLIENT_DIR}/mcp.c
        ${CLIENT_DIR}/worker.c ${CLIENT_DIR}/webapi.c ${CLIENT_DIR}/channel.c ${CLIENT_DIR}/relink.c)
    # The session outliving its relay link: the relink's schedule, the resume and its proof, the probe, the held sends
    directgate_smoke(client_resilience_smoke ${CLIENT_DIR}/config.c ${CLIENT_DIR}/devices.c ${CLIENT_DIR}/login.c
        ${CLIENT_DIR}/relay.c ${CLIENT_DIR}/remote.c ${CLIENT_DIR}/forward.c ${CLIENT_DIR}/tree.c ${CLIENT_DIR}/mcp.c
        ${CLIENT_DIR}/worker.c ${CLIENT_DIR}/webapi.c ${CLIENT_DIR}/channel.c ${CLIENT_DIR}/relink.c)
endif()

# dg's data channel on the offering side - tries, the move to a direct route, the probe - over a stand-in peer and a
# clock each pass is given
directgate_smoke(client_channel_smoke ${CLIENT_DIR}/channel.c)
target_include_directories(client_channel_smoke PRIVATE ${CLIENT_DIR})

# cp -r and mv between the two sides, against a stand-in device acting on a real directory
if(NOT WIN32)
    directgate_smoke(client_tree_smoke ${CLIENT_DIR}/remote.c ${CLIENT_DIR}/forward.c ${CLIENT_DIR}/tree.c)
endif()

# dg forward against a device played by the agent's tunnel code: listeners, checks, connections over TCP and a local
# socket, refusals, the stream limit, a device that breaks the protocol, a transport that fails. Unix only, as the
# test's local sockets are; with a clock the test moves for the deadlines, where the linker wraps.
if(NOT WIN32)
    directgate_smoke(client_forward_smoke ${CLIENT_DIR}/remote.c ${CLIENT_DIR}/forward.c ${CLIENT_DIR}/tree.c)
    target_include_directories(client_forward_smoke PRIVATE ${CLIENT_DIR})
    if(NOT APPLE)
        target_link_options(client_forward_smoke PRIVATE -Wl,--wrap=XTime_GetMonoMs)
        target_compile_definitions(client_forward_smoke PRIVATE FWD_SMOKE_CLOCK)
    endif()
endif()

# Workers, which keep connections open between commands: one on a real event loop and socket, with a stand-in for the
# route to the device and a clock the test turns. Unix only, as the feature is.
if(NOT WIN32)
    directgate_smoke(client_worker_smoke ${CLIENT_DIR}/worker.c)
    if(NOT APPLE)
        # Another user at the other end of a socket, without one
        target_link_options(client_worker_smoke PRIVATE -Wl,--wrap=getsockopt)
    endif()
endif()

# The client sources include their neighbour headers by bare name
foreach(test
        client_devices_smoke
        client_pick_smoke
        client_config_smoke
        client_login_smoke
        client_login_guards_smoke
        client_relay_smoke
        client_relink_smoke
        client_webapi_smoke
        client_mcp_smoke)
    target_include_directories(${test} PRIVATE ${CLIENT_DIR})
endforeach()

# Drives the file-manager handlers against a real session send path, so it
# needs the same source set as the lifecycle test.
directgate_smoke(session_files_smoke
    ${AGENT_DIR}/config.c
    ${AGENT_DIR}/fwdpolicy.c
    ${AGENT_DIR}/desktop/desktop.c
    ${AGENT_DIR}/desktop/display.c
    ${AGENT_DIR}/desktop/input.c
    ${AGENT_DIR}/desktop/stream.c
    ${AGENT_DIR}/enroll.c
    ${AGENT_DIR}/keymgr.c
    ${AGENT_DIR}/files.c
    ${AGENT_DIR}/search.c
    ${AGENT_DIR}/session.c
    ${AGENT_DIR}/term.c
    ${AGENT_DIR}/command.c
    ${AGENT_DIR}/forward.c
    ${AGENT_DIR}/directgate.c)
directgate_smoke_desktop(session_files_smoke)
target_compile_definitions(session_files_smoke PRIVATE DIRECTGATE_TESTING)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(session_files_smoke PRIVATE -Wno-unused-function)
endif()

# The connection layer's refusals. Includes directgate.c itself for its static
# handlers, so it is not among the sources.
directgate_smoke(directgate_guards_smoke
    ${AGENT_DIR}/config.c
    ${AGENT_DIR}/fwdpolicy.c
    ${AGENT_DIR}/desktop/desktop.c
    ${AGENT_DIR}/desktop/display.c
    ${AGENT_DIR}/desktop/input.c
    ${AGENT_DIR}/desktop/stream.c
    ${AGENT_DIR}/enroll.c
    ${AGENT_DIR}/keymgr.c
    ${AGENT_DIR}/files.c
    ${AGENT_DIR}/search.c
    ${AGENT_DIR}/session.c
    ${AGENT_DIR}/term.c
    ${AGENT_DIR}/command.c
    ${AGENT_DIR}/forward.c)
directgate_smoke_desktop(directgate_guards_smoke)
target_compile_definitions(directgate_guards_smoke PRIVATE DIRECTGATE_TESTING)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(directgate_guards_smoke PRIVATE -Wno-unused-function)
endif()

directgate_smoke(auth_flow_smoke
    ${AGENT_DIR}/config.c
    ${AGENT_DIR}/fwdpolicy.c
    ${AGENT_DIR}/desktop/desktop.c
    ${AGENT_DIR}/desktop/display.c
    ${AGENT_DIR}/desktop/input.c
    ${AGENT_DIR}/desktop/stream.c
    ${AGENT_DIR}/enroll.c
    ${AGENT_DIR}/keymgr.c
    ${AGENT_DIR}/files.c
    ${AGENT_DIR}/search.c
    ${AGENT_DIR}/session.c
    ${AGENT_DIR}/term.c
    ${AGENT_DIR}/command.c
    ${AGENT_DIR}/forward.c
    ${AGENT_DIR}/directgate.c)
directgate_smoke_desktop(auth_flow_smoke)
target_compile_definitions(auth_flow_smoke PRIVATE DIRECTGATE_TESTING)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(auth_flow_smoke PRIVATE -Wno-unused-function)
endif()

# The agent's login handling with each of its allocations failing in turn: the sources auth_flow_smoke
# compiles, linked with the allocator wrapped (see alloc_fail_smoke above).
if(UNIX AND NOT APPLE)
    directgate_smoke(alloc_fail_agent_smoke
        ${AGENT_DIR}/config.c
        ${AGENT_DIR}/fwdpolicy.c
        ${AGENT_DIR}/desktop/desktop.c
        ${AGENT_DIR}/desktop/display.c
        ${AGENT_DIR}/desktop/input.c
        ${AGENT_DIR}/desktop/stream.c
        ${AGENT_DIR}/enroll.c
        ${AGENT_DIR}/keymgr.c
        ${AGENT_DIR}/files.c
        ${AGENT_DIR}/search.c
        ${AGENT_DIR}/session.c
        ${AGENT_DIR}/term.c
        ${AGENT_DIR}/command.c
        ${AGENT_DIR}/forward.c
        ${AGENT_DIR}/directgate.c)
    directgate_smoke_desktop(alloc_fail_agent_smoke)
    target_compile_definitions(alloc_fail_agent_smoke PRIVATE DIRECTGATE_TESTING)
    target_link_options(alloc_fail_agent_smoke PRIVATE
        -Wl,--wrap=malloc -Wl,--wrap=calloc -Wl,--wrap=realloc -Wl,--wrap=free -Wl,--wrap=strdup)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(alloc_fail_agent_smoke PRIVATE -Wno-unused-function)
    endif()
endif()

directgate_smoke(connection_lifecycle_smoke
    ${AGENT_DIR}/config.c
    ${AGENT_DIR}/fwdpolicy.c
    ${AGENT_DIR}/desktop/desktop.c
    ${AGENT_DIR}/desktop/display.c
    ${AGENT_DIR}/desktop/input.c
    ${AGENT_DIR}/desktop/stream.c
    ${AGENT_DIR}/enroll.c
    ${AGENT_DIR}/keymgr.c
    ${AGENT_DIR}/files.c
    ${AGENT_DIR}/search.c
    ${AGENT_DIR}/session.c
    ${AGENT_DIR}/term.c
    ${AGENT_DIR}/command.c
    ${AGENT_DIR}/forward.c
    ${AGENT_DIR}/directgate.c)
directgate_smoke_desktop(connection_lifecycle_smoke)
target_compile_definitions(connection_lifecycle_smoke PRIVATE DIRECTGATE_TESTING)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(connection_lifecycle_smoke PRIVATE -Wno-unused-function)
endif()

# The relay re-probe after repeated reconnect failures, against an in-process
# HTTPS API; needs the whole connection layer, like the lifecycle test above.
directgate_smoke(relay_reprobe_smoke
    ${AGENT_DIR}/config.c
    ${AGENT_DIR}/fwdpolicy.c
    ${AGENT_DIR}/desktop/desktop.c
    ${AGENT_DIR}/desktop/display.c
    ${AGENT_DIR}/desktop/input.c
    ${AGENT_DIR}/desktop/stream.c
    ${AGENT_DIR}/enroll.c
    ${AGENT_DIR}/keymgr.c
    ${AGENT_DIR}/files.c
    ${AGENT_DIR}/search.c
    ${AGENT_DIR}/session.c
    ${AGENT_DIR}/term.c
    ${AGENT_DIR}/command.c
    ${AGENT_DIR}/forward.c
    ${AGENT_DIR}/directgate.c)
directgate_smoke_desktop(relay_reprobe_smoke)
target_compile_definitions(relay_reprobe_smoke PRIVATE DIRECTGATE_TESTING)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(relay_reprobe_smoke PRIVATE -Wno-unused-function)
endif()

# The in-session token refresh on its worker, against an in-process HTTPS API
# that can hold its answer; needs the whole connection layer as well.
directgate_smoke(token_refresh_smoke
    ${AGENT_DIR}/config.c
    ${AGENT_DIR}/fwdpolicy.c
    ${AGENT_DIR}/desktop/desktop.c
    ${AGENT_DIR}/desktop/display.c
    ${AGENT_DIR}/desktop/input.c
    ${AGENT_DIR}/desktop/stream.c
    ${AGENT_DIR}/enroll.c
    ${AGENT_DIR}/keymgr.c
    ${AGENT_DIR}/files.c
    ${AGENT_DIR}/search.c
    ${AGENT_DIR}/session.c
    ${AGENT_DIR}/term.c
    ${AGENT_DIR}/command.c
    ${AGENT_DIR}/forward.c
    ${AGENT_DIR}/directgate.c)
directgate_smoke_desktop(token_refresh_smoke)
target_compile_definitions(token_refresh_smoke PRIVATE DIRECTGATE_TESTING)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(token_refresh_smoke PRIVATE -Wno-unused-function)
endif()

# Refreshed tokens saved on a worker, with a disk that is held back, slow or failing. A thread that can not be
# started needs the linker to wrap the call.
directgate_smoke(config_save_smoke
    ${AGENT_DIR}/config.c
    ${AGENT_DIR}/fwdpolicy.c
    ${AGENT_DIR}/desktop/desktop.c
    ${AGENT_DIR}/desktop/display.c
    ${AGENT_DIR}/desktop/input.c
    ${AGENT_DIR}/desktop/stream.c
    ${AGENT_DIR}/enroll.c
    ${AGENT_DIR}/keymgr.c
    ${AGENT_DIR}/files.c
    ${AGENT_DIR}/search.c
    ${AGENT_DIR}/session.c
    ${AGENT_DIR}/term.c
    ${AGENT_DIR}/command.c
    ${AGENT_DIR}/forward.c
    ${AGENT_DIR}/directgate.c)
directgate_smoke_desktop(config_save_smoke)
target_compile_definitions(config_save_smoke PRIVATE DIRECTGATE_TESTING)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(config_save_smoke PRIVATE -Wno-unused-function)
endif()
if(UNIX AND NOT APPLE)
    target_compile_definitions(config_save_smoke PRIVATE DIRECTGATE_TEST_WRAP_THREAD)
    target_link_options(config_save_smoke PRIVATE -Wl,--wrap=XThread_Create)
endif()

# Messages that end a session inside their own handler; needs the whole
# dispatch layer, and one case runs a real shell behind a PTY endpoint.
directgate_smoke(session_lifetime_smoke
    ${AGENT_DIR}/config.c
    ${AGENT_DIR}/fwdpolicy.c
    ${AGENT_DIR}/desktop/desktop.c
    ${AGENT_DIR}/desktop/display.c
    ${AGENT_DIR}/desktop/input.c
    ${AGENT_DIR}/desktop/stream.c
    ${AGENT_DIR}/enroll.c
    ${AGENT_DIR}/keymgr.c
    ${AGENT_DIR}/files.c
    ${AGENT_DIR}/search.c
    ${AGENT_DIR}/session.c
    ${AGENT_DIR}/term.c
    ${AGENT_DIR}/command.c
    ${AGENT_DIR}/forward.c
    ${AGENT_DIR}/directgate.c)
directgate_smoke_desktop(session_lifetime_smoke)
target_compile_definitions(session_lifetime_smoke PRIVATE DIRECTGATE_TESTING)
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(session_lifetime_smoke PRIVATE -Wno-unused-function)
endif()

# Non-interactive commands ("exec" sessions): real programs behind event-loop
# endpoints, driven through the dispatch layer.
if(UNIX)
    directgate_smoke(session_exec_smoke
        ${AGENT_DIR}/config.c
        ${AGENT_DIR}/fwdpolicy.c
        ${AGENT_DIR}/desktop/desktop.c
        ${AGENT_DIR}/desktop/display.c
        ${AGENT_DIR}/desktop/input.c
        ${AGENT_DIR}/desktop/stream.c
        ${AGENT_DIR}/enroll.c
        ${AGENT_DIR}/keymgr.c
        ${AGENT_DIR}/files.c
        ${AGENT_DIR}/search.c
        ${AGENT_DIR}/session.c
        ${AGENT_DIR}/term.c
        ${AGENT_DIR}/command.c
        ${AGENT_DIR}/forward.c
        ${AGENT_DIR}/directgate.c)
    directgate_smoke_desktop(session_exec_smoke)
    target_compile_definitions(session_exec_smoke PRIVATE DIRECTGATE_TESTING)
    # Megabytes of output sealed and opened again: half a minute of it under valgrind
    set_tests_properties(session_exec_smoke PROPERTIES TIMEOUT 300)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(session_exec_smoke PRIVATE -Wno-unused-function)
    endif()
endif()

# Port forwarding ("forward" sessions): the agent's side, through the dispatch layer, to real loopback targets; with a
# clock the test holds where a minute of refusals has to pass, where the linker wraps.
if(UNIX)
    directgate_smoke(session_forward_smoke
        ${AGENT_DIR}/config.c
        ${AGENT_DIR}/fwdpolicy.c
        ${AGENT_DIR}/desktop/desktop.c
        ${AGENT_DIR}/desktop/display.c
        ${AGENT_DIR}/desktop/input.c
        ${AGENT_DIR}/desktop/stream.c
        ${AGENT_DIR}/enroll.c
        ${AGENT_DIR}/keymgr.c
        ${AGENT_DIR}/files.c
        ${AGENT_DIR}/search.c
        ${AGENT_DIR}/session.c
        ${AGENT_DIR}/term.c
        ${AGENT_DIR}/command.c
        ${AGENT_DIR}/forward.c
        ${AGENT_DIR}/directgate.c)
    directgate_smoke_desktop(session_forward_smoke)
    target_compile_definitions(session_forward_smoke PRIVATE DIRECTGATE_TESTING)
    if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(session_forward_smoke PRIVATE -Wno-unused-function)
    endif()
    if(NOT APPLE)
        target_link_options(session_forward_smoke PRIVATE -Wl,--wrap=XTime_GetMonoMs)
        target_compile_definitions(session_forward_smoke PRIVATE SESSION_FWD_CLOCK)
    endif()
endif()

# The streams of a "forward" session, both ends of the tunnel back to back on real loopback sockets
if(UNIX)
    directgate_smoke(tunnel_smoke)
    # Megabytes through deliberately small socket buffers: tens of seconds of it under valgrind
    set_tests_properties(tunnel_smoke PROPERTIES TIMEOUT 300)
endif()

# Every test runs with a home directory of its own. Code under test that falls back to a default path - the agent's
# config is ~/.config/directgate/agent.json - otherwise writes into the real home of whoever runs the suite, and
# enroll_api_smoke did: it saved its fixture over the developer's own agent config on every run. Appended last, so a
# test that sets its own ENVIRONMENT above keeps it.
set(DIRECTGATE_TEST_HOME "${CMAKE_CURRENT_BINARY_DIR}/test-home")
file(MAKE_DIRECTORY "${DIRECTGATE_TEST_HOME}")
get_property(_dg_tests DIRECTORY PROPERTY TESTS)
if(_dg_tests)
    set_property(TEST ${_dg_tests} APPEND PROPERTY ENVIRONMENT "HOME=${DIRECTGATE_TEST_HOME}")
endif()

# Optional coverage-guided parser fuzzing. Recompile only the parser units
# with libFuzzer coverage; xcommon supplies their ordinary dependencies.
option(DIRECTGATE_BUILD_FUZZERS "Build Clang libFuzzer wire parser target" OFF)
if(DIRECTGATE_BUILD_FUZZERS)
    if(NOT CMAKE_C_COMPILER_ID MATCHES "Clang" OR NOT DIRECTGATE_ENABLE_SANITIZERS)
        message(FATAL_ERROR "Fuzzing requires Clang and DIRECTGATE_ENABLE_SANITIZERS=ON")
    endif()
    add_executable(fuzz_wire fuzz_wire.c
        ${COMMON_DIR}/protocol.c ${COMMON_DIR}/webrtc.c
        ${AGENT_DIR}/keymgr.c ${AGENT_DIR}/enroll.c ${AGENT_DIR}/config.c ${AGENT_DIR}/fwdpolicy.c
        ${CMAKE_SOURCE_DIR}/libxutils/src/data/json.c
        ${CMAKE_SOURCE_DIR}/libxutils/src/net/ws.c)
    target_include_directories(fuzz_wire PRIVATE ${CMAKE_SOURCE_DIR} ${AGENT_DIR})
    target_link_libraries(fuzz_wire PRIVATE xcommon)
    target_compile_options(fuzz_wire PRIVATE -fsanitize=fuzzer-no-link)
    target_link_options(fuzz_wire PRIVATE -fsanitize=fuzzer)
endif()
