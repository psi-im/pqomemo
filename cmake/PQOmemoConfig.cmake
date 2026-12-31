# SPDX-License-Identifier: AGPL-3.0-only
if(TARGET PQOmemo::PQOmemo)
    return()
endif()
get_filename_component(_pq_root "${CMAKE_CURRENT_LIST_DIR}/../../.." ABSOLUTE)
add_library(PQOmemo::PQOmemo STATIC IMPORTED)
set_target_properties(PQOmemo::PQOmemo PROPERTIES
    IMPORTED_LOCATION "${_pq_root}/lib/libpqomemo.a"
    INTERFACE_INCLUDE_DIRECTORIES "${_pq_root}/include")
if(MINGW)
    target_link_libraries(PQOmemo::PQOmemo INTERFACE advapi32 kernel32 ntdll userenv ws2_32 dbghelp)
elseif(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_libraries(PQOmemo::PQOmemo INTERFACE dl pthread m rt util)
else()
    message(FATAL_ERROR "Use a matching Linux or MinGW PQOmemo package")
endif()
unset(_pq_root)
