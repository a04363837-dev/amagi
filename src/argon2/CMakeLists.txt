# AMAGI: Argon2 reference implementation (CC0 / Apache-2.0), used for the memory-hard anti-spam proof of work.
add_library(amagi_argon2 STATIC EXCLUDE_FROM_ALL
  argon2.c
  core.c
  encoding.c
  ref.c
  thread.c
  blake2/blake2b.c
)
target_include_directories(amagi_argon2 PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_compile_definitions(amagi_argon2 PRIVATE ARGON2_NO_THREADS)
set_target_properties(amagi_argon2 PROPERTIES POSITION_INDEPENDENT_CODE ON C_STANDARD 99)
