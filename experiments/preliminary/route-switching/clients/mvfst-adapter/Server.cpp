// Matching static HTTP/3 endpoint based on the pinned Proxygen HQServer sample.
#include <fizz/backend/openssl/certificate/CertUtils.h>
#include <fizz/server/DefaultCertManager.h>
#include <folly/init/Init.h>
#include <proxygen/httpserver/samples/hq/HQServer.h>
#include <proxygen/httpserver/samples/hq/SampleHandlers.h>

#include <charconv>
#include <csignal>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <pthread.h>
#include <stdexcept>
#include <string_view>
#include <system_error>

namespace {
using namespace std::chrono_literals;
constexpr const char* usage =
    "usage: trp-mvfst-server BIND_IP PORT ROOT CERT KEY [BIDI_CREDIT]\n";

unsigned number(std::string_view text, unsigned max) {
  unsigned value;
  const auto [end, error] = std::from_chars(text.data(), text.data() + text.size(), value);
  if (error != std::errc{} || end != text.data() + text.size() || value > max) {
    throw std::runtime_error("invalid port or bidi credit");
  }
  return value;
}

std::string read(const char* path) {
  std::ifstream input(path);
  if (!input) {
    throw std::runtime_error(std::string("cannot read ") + path);
  }
  return {std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
}

std::shared_ptr<fizz::server::FizzServerContext> tlsContext(const char* cert, const char* key) {
  std::unique_ptr<fizz::SelfCert> identity;
  fizz::Error error;
  FIZZ_THROW_ON_ERROR(fizz::openssl::CertUtils::makeSelfCert(identity, error, read(cert), read(key)), error);
  auto manager = std::make_shared<fizz::server::DefaultCertManager>();
  manager->addCertAndSetDefault(std::move(identity));
  auto tls = std::make_shared<fizz::server::FizzServerContext>();
  tls->setCertManager(std::move(manager));
  tls->setSupportedAlpns({"h3"});
  tls->setAlpnMode(fizz::server::AlpnMode::Required);
  tls->setVersionFallbackEnabled(false);
  tls->setSendNewSessionTicket(false);
  tls->setEarlyDataSettings(false, {}, nullptr);
  return tls;
}
} // namespace

int main(int argc, char** argv) {
  sigset_t signals;
  sigemptyset(&signals);
  sigaddset(&signals, SIGTERM);
  sigaddset(&signals, SIGINT);
  const int signalError = pthread_sigmask(SIG_BLOCK, &signals, nullptr);
  if (signalError != 0) {
    std::cerr << "cannot block stop signals: " << signalError << '\n';
    return 2;
  }
  const folly::Init init(&argc, &argv, folly::InitOptions{}.useGFlags(false));
  try {
    if (argc == 2 && std::string_view(argv[1]) == "--help") {
      std::cout << usage;
      return 0;
    }
    if (argc != 6 && argc != 7) {
      std::cerr << usage;
      return 2;
    }
    const auto port = number(argv[2], 65535);
    const auto root = std::filesystem::canonical(argv[3]);
    if (!std::filesystem::is_directory(root)) {
      throw std::runtime_error("static root must be a directory");
    }
    quic::samples::HQServerParams params;
    params.serverThreads = 1;
    params.protocol = "h3";
    params.quicVersions = {quic::QuicVersion::QUIC_V1};
    params.txnTimeout = 120s;
    params.transportSettings.advertisedInitialConnectionFlowControlWindow = 8 * 1024 * 1024;
    params.transportSettings.advertisedInitialBidiLocalStreamFlowControlWindow = 8 * 1024 * 1024;
    params.transportSettings.advertisedInitialBidiRemoteStreamFlowControlWindow = 8 * 1024 * 1024;
    params.transportSettings.defaultCongestionController = quic::CongestionControlType::Cubic;
    params.transportSettings.pacingEnabled = true;
    params.transportSettings.idleTimeout = 120s;
    params.transportSettings.attemptEarlyData = false;
    params.transportSettings.advertisedInitialMaxStreamsBidi = argc == 7 ? number(argv[6], 65535) : 100;
    const quic::samples::HandlerParams handlerParams("h3", port, "1.1");
    quic::samples::HQServer server(
        params,
        [handlerParams, root](proxygen::HTTPMessage*) {
          // The sample's handler retains itself until transaction detach.
          return quic::samples::StaticFileHandler::make(handlerParams, root.string()).get();
        },
        [](proxygen::HQSession* session) {
          auto socket = CHECK_NOTNULL(session)->getQuicSocket();
          auto alpn = socket->getAppProtocol();
          const bool cubic = socket->getTransportInfo().congestionControlType == quic::CongestionControlType::Cubic;
          CHECK(cubic && alpn && *alpn == "h3") << "expected live h3/CUBIC server transport";
          std::cerr << "mvfst server transport: h3 cubic peer=" << socket->getPeerAddress().describe() << std::endl;
        },
        tlsContext(argv[4], argv[5]));
    server.start(folly::SocketAddress(argv[1], port));
    server.waitUntilInitialized();
    std::cout << "listening on " << server.getAddress().describe() << std::endl;
    int signum;
    const auto error = sigwait(&signals, &signum);
    server.stop();
    if (error != 0) {
      throw std::system_error(error, std::generic_category(), "sigwait");
    }
    return 0;
  } catch (const std::exception& error) {
    std::cerr << "trp-mvfst-server: " << error.what() << '\n';
    return 2;
  }
}
