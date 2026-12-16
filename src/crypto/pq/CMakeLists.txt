# AMAGI: post-quantum signatures. Reference ("clean") implementations from
# PQClean: Falcon-padded-512 (MIT) and ML-DSA-44 / FIPS 204 (public domain).
enable_language(C)

add_library(amagi_pq_falcon OBJECT
  falcon512/codec.c falcon512/common.c falcon512/fft.c falcon512/fpr.c
  falcon512/keygen.c falcon512/pqclean.c falcon512/rng.c falcon512/sign.c falcon512/vrfy.c
)
target_include_directories(amagi_pq_falcon PRIVATE falcon512 common)

add_library(amagi_pq_mldsa OBJECT
  mldsa44/ntt.c mldsa44/packing.c mldsa44/poly.c mldsa44/polyvec.c mldsa44/reduce.c
  mldsa44/rounding.c mldsa44/sign.c mldsa44/symmetric-shake.c
)
target_include_directories(amagi_pq_mldsa PRIVATE mldsa44 common)

add_library(amagi_pq_common OBJECT common/fips202.c common/randombytes_amagi.c)
target_include_directories(amagi_pq_common PRIVATE common)

foreach(t amagi_pq_falcon amagi_pq_mldsa amagi_pq_common)
  set_target_properties(${t} PROPERTIES POSITION_INDEPENDENT_CODE ON C_STANDARD 11 C_STANDARD_REQUIRED ON)
endforeach()

add_library(amagi_pq STATIC EXCLUDE_FROM_ALL
  pqsig.cpp
  $<TARGET_OBJECTS:amagi_pq_falcon>
  $<TARGET_OBJECTS:amagi_pq_mldsa>
  $<TARGET_OBJECTS:amagi_pq_common>
)
target_include_directories(amagi_pq PRIVATE common falcon512)
target_link_libraries(amagi_pq PRIVATE core_interface)
