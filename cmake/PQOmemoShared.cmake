# SPDX-License-Identifier: AGPL-3.0-only
if(TARGET PQOmemo::PQOmemo)
    return()
endif()
get_filename_component(_pq_lib "${CMAKE_CURRENT_LIST_DIR}/../.." ABSOLUTE)
add_library(PQOmemo::PQOmemo SHARED IMPORTED)
set_target_properties(PQOmemo::PQOmemo PROPERTIES
    IMPORTED_LOCATION "${_pq_lib}/libpqomemo.so.0"
    IMPORTED_SONAME "libpqomemo.so.0"
    INTERFACE_INCLUDE_DIRECTORIES "${_pq_lib}/../../include")
unset(_pq_lib)
