build_lib_example(
  NAME unified-certificate-test
  SOURCE_FILES certificates/unified-certificate-test.cc
)

build_lib_example(
  NAME certificate-format-packet-test
  SOURCE_FILES certificates/certificate-format-packet-test.cc
  LIBRARIES_TO_LINK ${libcore} ${libnetwork}
)

build_lib_example(
  NAME certificate-udp-test
  SOURCE_FILES certificates/certificate-udp-test.cc
  LIBRARIES_TO_LINK ${libcore} ${libnetwork} ${libinternet} ${libpoint-to-point}
)
