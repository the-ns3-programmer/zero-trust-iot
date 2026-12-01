option(NS3_CRYPTOPP "Enable Crypto++ support in zero-trust-iot" OFF)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)

set(zt_libraries
    ${libcore}
    ${libnetwork}
    ${libinternet}
    ${libwifi}
    OpenSSL::Crypto
)

if(NS3_CRYPTOPP)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(CRYPTOPP REQUIRED cryptopp)
  include_directories(${CRYPTOPP_INCLUDE_DIRS})
  add_definitions(-DENABLE_CRYPTOPP)
  list(APPEND zt_libraries ${CRYPTOPP_LIBRARIES})
endif()

set(zt_sources
    model/zt-certificate.cc
    model/zt-cbor-certificate.cc
    model/zt-x509-certificate.cc
    model/zt-ecqv-certificate.cc
    model/zt-certificate-format.cc
    model/zt-certificate-header.cc
    model/zt-encryption-utils.cc
    model/zt-policy-engine.cc
    model/zt-logger.cc
    model/zt-tls-handshake.cc
    model/zt-ipv4-hook.cc
    model/zt-identity-registry.cc
    model/zt-hash-utils.cc
    model/zt-dynamic-trust-scorer.cc
    model/zt-context-drift-validator.cc
)

set(zt_headers
    model/zt-certificate.h
    model/zt-certificate-strategy.h
    model/zt-cbor-certificate.h
    model/zt-x509-certificate.h
    model/zt-ecqv-certificate.h
    model/zt-certificate-format.h
    model/zt-certificate-header.h
    model/zt-encryption-utils.h
    model/zt-policy-engine.h
    model/zt-logger.h
    model/zt-tls-handshake.h
    model/zt-ipv4-hook.h
    model/zt-identity-registry.h
    model/zt-hash-utils.h
    model/zt-dynamic-trust-scorer.h
    model/zt-context-drift-validator.h
)

build_lib(
  LIBNAME zero-trust-iot
  SOURCE_FILES ${zt_sources}
  HEADER_FILES ${zt_headers}
  LIBRARIES_TO_LINK ${zt_libraries}
)
