cmake_minimum_required(VERSION 3.21)
project(lattice LANGUAGES C)

option(LATTICE_BUILD_CLI "Build the lattice-verify command" OFF)
option(LATTICE_INSTALL "Install the verifier and its CMake package" ${PROJECT_IS_TOP_LEVEL})

add_library(lattice_verify STATIC src/tiny.c src/tiny_xof.c src/stream.c src/fixed.c)
add_library(lattice::verify ALIAS lattice_verify)
set_target_properties(lattice_verify PROPERTIES EXPORT_NAME verify C_STANDARD 11 C_EXTENSIONS OFF)
target_compile_features(lattice_verify PRIVATE c_std_11)
target_include_directories(lattice_verify PUBLIC
    "$<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>")

if(LATTICE_BUILD_CLI)
    add_executable(lattice-verify tools/verify.c)
    target_compile_features(lattice-verify PRIVATE c_std_11)
    set_target_properties(lattice-verify PROPERTIES C_STANDARD 11 C_EXTENSIONS OFF)
    target_link_libraries(lattice-verify PRIVATE lattice::verify)
endif()

if(LATTICE_INSTALL)
    include(GNUInstallDirs)
    include(CMakePackageConfigHelpers)
    set(config_dir "${CMAKE_INSTALL_LIBDIR}/cmake/lattice")
    target_include_directories(lattice_verify PUBLIC
        "$<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>")
    install(TARGETS lattice_verify EXPORT latticeTargets
            ARCHIVE DESTINATION "${CMAKE_INSTALL_LIBDIR}")
    install(FILES include/lattice/tiny.h include/lattice/stream.h include/lattice/fixed.h
            DESTINATION "${CMAKE_INSTALL_INCLUDEDIR}/lattice")
    if(LATTICE_BUILD_CLI)
        install(TARGETS lattice-verify RUNTIME DESTINATION "${CMAKE_INSTALL_BINDIR}")
    endif()
    configure_package_config_file(cmake/latticeConfig.cmake.in
        "${CMAKE_CURRENT_BINARY_DIR}/latticeConfig.cmake" INSTALL_DESTINATION "${config_dir}")
    install(FILES "${CMAKE_CURRENT_BINARY_DIR}/latticeConfig.cmake" DESTINATION "${config_dir}")
    install(EXPORT latticeTargets NAMESPACE lattice:: DESTINATION "${config_dir}")
endif()
