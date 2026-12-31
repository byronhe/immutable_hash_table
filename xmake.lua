set_project("immutable_hash_table")
set_version("0.1.0")
set_languages("cxx20")

add_rules("mode.debug", "mode.release")
set_defaultmode("release")

option("native")
    set_default(false)
    set_showmenu(true)
    set_description("Use -march=native (-mtune=znver2 on x86_64 Linux) instead of portable Haswell/ARMv8 baseline")
option_end()

option("aes")
    set_default(true)
    set_showmenu(true)
    set_description("Enable hardware AES GxHash64 support via header-only third_party/gxhash.h")
option_end()

option("asan")
    set_default(false)
    set_showmenu(true)
    set_description("Enable AddressSanitizer + UndefinedBehaviorSanitizer on immht tests and benchmarks")
option_end()

target("immht")
    set_kind("headeronly")
    add_includedirs("include", {public = true})
    add_sysincludedirs("third_party", {public = true})
    if has_config("aes") then
        if is_arch("x86_64", "x64") then
            add_cxflags("-maes", {public = true, force = true})
        elseif is_arch("arm64", "aarch64") then
            add_cxflags("-march=armv8-a+crypto", {public = true, force = true})
        end
    else
        add_defines("IMMHT_DISABLE_GXHASH=1", {public = true})
        if is_arch("x86_64", "x64") then
            add_cxflags("-mno-aes", {public = true, force = true})
        end
    end

local function configure_immht_flags()
    add_cxflags("-Wall", "-Wextra", "-Wpedantic", {force = true})
    if is_mode("release") then
        add_cxflags("-O3", "-DNDEBUG", {force = true})
    end
    if has_config("asan") then
        add_cxflags("-fsanitize=address,undefined", "-fno-omit-frame-pointer", {force = true})
        add_ldflags("-fsanitize=address,undefined", {force = true})
    end
    if is_arch("x86_64", "x64") then
        if has_config("native") then
            if is_plat("linux") then
                add_cxflags("-march=native", "-mtune=znver2", {force = true})
            else
                add_cxflags("-march=native", {force = true})
            end
        else
            add_cxflags("-march=haswell", {force = true})
        end
    elseif is_arch("arm64", "aarch64") and not has_config("aes") then
        add_cxflags("-march=armv8-a", {force = true})
    end
end

target("test_immht")
    set_kind("binary")
    add_deps("immht")
    add_files("tests/test_immht.cpp")
    configure_immht_flags()

local fb_inc = os.getenv("FLATBUFFERS_INCLUDE_DIR") or ""
if os.isdir(fb_inc) then
    target("test_fb64_integration")
        set_kind("binary")
        add_deps("immht")
        add_defines("FLATBUFFERS_MAX_ALIGNMENT=64")
        add_includedirs(fb_inc)
        add_files("tests/test_fb64_integration.cpp")
        configure_immht_flags()
end

target("bench_immht")
    set_kind("binary")
    add_deps("immht")
    add_files("benchmarks/bench_immht.cpp")
    configure_immht_flags()
