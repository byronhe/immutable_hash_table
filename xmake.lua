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

target("immht")
    set_kind("headeronly")
    add_includedirs("include", {public = true})

local function configure_immht_flags()
    add_cxflags("-Wall", "-Wextra", "-Wpedantic", {force = true})
    if is_mode("release") then
        add_cxflags("-O3", "-DNDEBUG", {force = true})
    end
    if is_arch("x86_64", "x64") then
        if has_config("native") then
            if is_plat("linux") then
                add_cxflags("-march=native", "-mtune=znver2", "-maes", {force = true})
            else
                add_cxflags("-march=native", "-maes", {force = true})
            end
        else
            add_cxflags("-march=haswell", "-maes", {force = true})
        end
    elseif is_arch("arm64", "aarch64") then
        add_cxflags("-march=armv8-a+crypto", {force = true})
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
