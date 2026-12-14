# Included from the pinned upstream proxygen/httpserver/CMakeLists.txt.
add_executable(trp-mvfst-worker samples/hq/trp/Worker.cpp)
target_compile_options(trp-mvfst-worker PRIVATE ${_PROXYGEN_COMMON_COMPILE_OPTIONS})
target_link_libraries(trp-mvfst-worker PRIVATE
  proxygen_http_session_hq_upstream_session
  mvfst::mvfst_client_client
  mvfst::mvfst_common_events_folly_eventbase
  mvfst::mvfst_common_events_highres_quic_timer
  mvfst::mvfst_common_udpsocket_folly_async_udp_socket
  mvfst::mvfst_congestion_control_congestion_controller_factory
  mvfst::mvfst_fizz_client_handshake
  mvfst::mvfst_logging_qlogger_common
  Folly::folly_init_init
  Folly::folly_json_dynamic
  fizz::fizz
  OpenSSL::Crypto
)

add_executable(trp-mvfst-server samples/hq/trp/Server.cpp)
target_compile_options(trp-mvfst-server PRIVATE ${_PROXYGEN_COMMON_COMPILE_OPTIONS})
target_link_libraries(trp-mvfst-server PRIVATE
  proxygen_hq_samples
  proxygen_hq_server
  mvfst::mvfst_logging_qlogger_common
  Folly::folly_init_init
  fizz::fizz
)

set_target_properties(trp-mvfst-worker trp-mvfst-server PROPERTIES
  RUNTIME_OUTPUT_DIRECTORY /trp-native
)
