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

option("asan")
    set_default(false)
    set_showmenu(true)
    set_description("Enable AddressSanitizer + UndefinedBehaviorSanitizer on immht tests and benchmarks")
option_end()

option("flatbuffers_inc")
    set_default("")
    set_showmenu(true)
    set_description("Path to FlatBuffers include directory for test_fb64_integration (or set FLATBUFFERS_INCLUDE_DIR)")
option_end()

target("immht")
    set_kind("headeronly")
    add_includedirs("include", {public = true})
    add_sysincludedirs("third_party", {public = true})
    if is_arch("x86_64", "x64") then
        add_cxflags("-maes", {public = true, force = true})
    elseif is_arch("arm64", "aarch64") then
        add_cxflags("-march=armv8-a+crypto", {public = true, force = true})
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
    end
end

target("test_immht")
    set_kind("binary")
    add_deps("immht")
    add_files("tests/test_immht.cpp")
    configure_immht_flags()

local fb_inc = get_config("flatbuffers_inc") or ""
if fb_inc == "" then
    fb_inc = os.getenv("FLATBUFFERS_INCLUDE_DIR") or ""
end
if #fb_inc > 0 and os.isdir(fb_inc) then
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

target("bench_suite")
    set_kind("binary")
    add_deps("immht")
    add_files("benchmarks/bench_suite.cpp")
    configure_immht_flags()

for _, ex in ipairs({"example_cppjieba", "example_int_maps", "example_int_sets"}) do
    target(ex)
        set_kind("binary")
        add_deps("immht")
        add_files("examples/" .. ex .. ".cpp")
        configure_immht_flags()
end

if is_arch("x86_64", "x64") then
    target("test_mixed_march")
        set_kind("binary")
        add_includedirs("include")
        add_sysincludedirs("third_party")
        add_cxflags("-Wall", "-Wextra", "-Wpedantic", {force = true})
        if is_mode("release") then
            add_cxflags("-O3", "-DNDEBUG", {force = true})
        end
        if has_config("asan") then
            add_cxflags("-fsanitize=address,undefined", "-fno-omit-frame-pointer", {force = true})
            add_ldflags("-fsanitize=address,undefined", {force = true})
        end
        add_files("tests/test_mixed_march_aes.cpp", {cxflags = {"-march=haswell", "-maes"}})
        add_files("tests/test_mixed_march_noaes.cpp", {cxflags = {"-march=x86-64", "-mno-aes"}})
end
