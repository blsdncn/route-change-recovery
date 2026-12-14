// Single-session Proxygen HTTP/3 adapter. Transport/session setup follows the
// pinned upstream hq sample; the application state machine is independent.
#include <fizz/backend/openssl/certificate/OpenSSLCertificateVerifier.h>
#include <folly/init/Init.h>
#include <folly/io/async/AsyncTimeout.h>
#include <folly/io/async/EventBase.h>
#include <folly/json/json.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509v3.h>
#include <proxygen/lib/http/HTTPException.h>
#include <proxygen/lib/http/session/HQUpstreamSession.h>
#include <quic/client/QuicClientTransport.h>
#include <quic/common/events/HighResQuicTimer.h>
#include <quic/common/udpsocket/FollyQuicAsyncUDPSocket.h>
#include <quic/congestion_control/CongestionControllerFactory.h>
#include <quic/fizz/client/handshake/FizzClientQuicHandshakeContext.h>

#include "RecoveryLog.h"

#include <algorithm>
#include <array>
#include <cerrno>
#include <csignal>
#include <cstdio>
#include <exception>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <limits>
#include <map>
#include <optional>
#include <stdexcept>
#include <string_view>
#include <system_error>
#include <strings.h>
#include <time.h>
#include <unistd.h>

namespace {
using namespace std::chrono_literals;
using folly::dynamic;
using proxygen::HTTPTransaction;
using Ns = int64_t;
using Time = std::optional<Ns>;

Ns monotonic() {
  timespec ts{};
  if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) {
    throw std::system_error(errno, std::generic_category(), "CLOCK_MONOTONIC");
  }
  return ts.tv_sec * Ns{1000000000} + ts.tv_nsec;
}

dynamic nullable(Time value) {
  return value ? dynamic(*value) : dynamic(nullptr);
}

std::string hex(const unsigned char* bytes, size_t len) {
  constexpr char digits[] = "0123456789abcdef";
  std::string value;
  value.reserve(len * 2);
  for (size_t i = 0; i < len; ++i) {
    value += digits[bytes[i] >> 4];
    value += digits[bytes[i] & 15];
  }
  return value;
}

std::string connectionId() {
  std::array<unsigned char, 16> id{};
  if (RAND_bytes(id.data(), id.size()) != 1) {
    throw std::runtime_error("RAND_bytes failed");
  }
  return hex(id.data(), id.size());
}

class VerifyDns final : public fizz::openssl::OpenSSLCertificateVerifier {
 public:
  VerifyDns(const std::string& file, std::string dns)
      : OpenSSLCertificateVerifier(fizz::VerificationContext::Client, load(file), {}),
        dns_(std::move(dns)) {}

  fizz::Status verify(std::shared_ptr<const fizz::Cert>& out,
                      fizz::Error& error,
                      const std::vector<std::shared_ptr<const fizz::PeerCert>>& chain) const override {
    folly::ssl::X509StoreCtxUniquePtr context;
    FIZZ_RETURN_ON_ERROR(verifyWithX509StoreCtx(context, error, chain));
    const auto leaf = X509_STORE_CTX_get0_cert(context.get());
    if (!leaf || X509_check_host(leaf, dns_.data(), dns_.size(),
                                X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS |
                                    X509_CHECK_FLAG_NEVER_CHECK_SUBJECT, nullptr) != 1) {
      return error.error("certificate DNS SAN mismatch", fizz::AlertDescription::bad_certificate,
                         fizz::Error::Category::Verifier);
    }
    out = chain.front();
    return fizz::Status::Success;
  }

 private:
  static folly::ssl::X509StoreUniquePtr load(const std::string& file) {
    folly::ssl::X509StoreUniquePtr store(X509_STORE_new());
    if (!store || X509_STORE_load_locations(store.get(), file.c_str(), nullptr) != 1) {
      throw std::runtime_error("cannot load TLS CA PEM");
    }
    return store;
  }
  std::string dns_;
};

class Log {
 public:
  Log(const std::string& path, dynamic identity) : identity_(std::move(identity)) {
    if (path == "-") {
      stream_ = stdout;
    } else {
      const int fd = open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0666);
      if (fd < 0) {
        throw std::system_error(errno, std::generic_category(), "exclusive event output");
      }
      stream_ = fdopen(fd, "w");
      if (!stream_) {
        const auto error = errno;
        close(fd);
        throw std::system_error(error, std::generic_category(), "fdopen");
      }
    }
  }
  ~Log() {
    if (stream_ != stdout) {
      fclose(stream_);
    }
  }
  void emit(const char* kind, Ns at, dynamic data, dynamic extensions = dynamic::object()) {
    auto row = identity_;
    row["record_type"] = "event";
    row["seq"] = seq_++;
    row["kind"] = kind;
    row["event_offset_ns"] = at;
    row["data"] = std::move(data);
    row["extensions"] = std::move(extensions);
    auto line = folly::toJson(row) + '\n';
    if (fwrite(line.data(), 1, line.size(), stream_) != line.size() || fflush(stream_) != 0) {
      throw std::system_error(errno, std::generic_category(), "writing event stream");
    }
  }
 private:
  dynamic identity_;
  FILE* stream_{nullptr};
  Ns seq_{0};
};

struct End {
  Ns at;
  const char* status;
  const char* reason;
  int code;
};

struct Request {
  Time scheduled, eligible, think, actual, stream, credit, status, first, last, lastReport;
  Ns total{0}, reported{0};
  bool identity{true};
  std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> hash{nullptr, EVP_MD_CTX_free};

  void startHash() {
    hash.reset(EVP_MD_CTX_new());
    if (!hash || EVP_DigestInit_ex(hash.get(), EVP_sha256(), nullptr) != 1) {
      throw std::runtime_error("SHA-256 initialization failed");
    }
  }
  std::string digest() {
    std::array<unsigned char, EVP_MAX_MD_SIZE> bytes{};
    unsigned len = 0;
    if (EVP_DigestFinal_ex(hash.get(), bytes.data(), &len) != 1 || len != 32) {
      throw std::runtime_error("SHA-256 finalization failed");
    }
    return hex(bytes.data(), len);
  }
};

class Worker final : private quic::QuicSocket::ConnectionSetupCallback,
                     private proxygen::HQSession::ConnectCallback,
                     private proxygen::HTTPSessionBase::InfoCallback {
  struct Handler final : proxygen::HTTPTransactionHandler, Request {
    Handler(Worker& owner, size_t requestIndex, Request state)
        : Request(std::move(state)), worker(owner), index(requestIndex) {}
    void setTransaction(HTTPTransaction* tx) noexcept override { txn = tx; }
    void detachTransaction() noexcept override { txn = nullptr; }
    void onHeadersComplete(std::unique_ptr<proxygen::HTTPMessage> msg) noexcept override {
      worker.headers(*this, std::move(msg));
    }
    void onTrailers(std::unique_ptr<proxygen::HTTPHeaders> headers) noexcept override {
      worker.trailers(*this, std::move(headers));
    }
    void onBody(std::unique_ptr<folly::IOBuf> chain) noexcept override {
      worker.body(*this, std::move(chain));
    }
    void onEOM() noexcept override { worker.eom(*this); }
    void onError(const proxygen::HTTPException& error) noexcept override { worker.error(*this, error); }
    void onGoaway(proxygen::ErrorCode) noexcept override { worker.goaway(); }
    void onEgressPaused() noexcept override {}
    void onEgressResumed() noexcept override {}
    Worker& worker;
    const size_t index;
    HTTPTransaction* txn{nullptr};
  };

  class Wakeup final : public folly::AsyncTimeout {
   public:
    Wakeup(folly::EventBase& evb, Worker& worker) : folly::AsyncTimeout(&evb), worker_(worker) {}
   private:
    void timeoutExpired() noexcept override { worker_.onWakeup(); }
    Worker& worker_;
  };

 public:
  explicit Worker(dynamic config)
      : config_(std::move(config)), session_(config_["session"]),
        requests_(session_["requests"]), gaps_(session_["think_times_ns"]),
        origin_(cfg("monotonic_origin_ns")), stop_(cfg("observation_end_offset_ns")),
        connectTimeout_(cfg("connect_timeout_ns")), requestTimeout_(cfg("request_timeout_ns")),
        interval_(cfg("progress_interval_ns")), scheduled_(cfg("start_offset_ns") + session_["phase_ns"].asInt()),
        sid_(session_["session_id"].asString()), bulk_(config_["workload"] == "bulk"),
        pageload_(config_["workload"] == "pageload"), cid_(connectionId()) {
    for (size_t i = 0; i < requests_.size(); ++i) {
      expected_ += object(i)["bytes"].asInt();
    }
  }

  int run() {
    auto tls = std::make_shared<fizz::client::FizzClientContext>();
    tls->setSupportedAlpns({"h3"});
    tls->setSendEarlyData(false);
    const auto dns = config_["server_name"].asString();
    auto handshake = quic::FizzClientQuicHandshakeContext::Builder()
        .setFizzClientContext(tls)
        .setCertificateVerifier(std::make_shared<VerifyDns>(config_["ca"].asString(), dns))
        .build();
    auto eventBase = std::make_shared<quic::FollyQuicEventBase>(&evb_);
    transport_ = std::make_shared<quic::QuicClientTransport>(eventBase,
        std::make_unique<quic::FollyQuicAsyncUDPSocket>(eventBase), std::move(handshake), 8);
    quic::TransportSettings settings;
    // The client opens the request stream and advertises credit for the response.
    settings.advertisedInitialConnectionFlowControlWindow = 8 * 1024 * 1024;
    settings.advertisedInitialBidiLocalStreamFlowControlWindow = 8 * 1024 * 1024;
    settings.advertisedInitialBidiRemoteStreamFlowControlWindow = 8 * 1024 * 1024;
    settings.defaultCongestionController = quic::CongestionControlType::Cubic;
    settings.pacingEnabled = true;
    settings.idleTimeout = 120s;
    settings.attemptEarlyData = false;
    settings.connectUDP = true;
    transport_->setPacingTimer(std::make_shared<quic::HighResQuicTimer>(&evb_, settings.pacingTimerResolution));
    // The factory setter resets the live controller; applying settings after
    // it instantiates the requested controller before the first Initial.
    transport_->setCongestionControllerFactory(std::make_shared<quic::DefaultCongestionControllerFactory>());
    transport_->setTransportSettings(settings);
    transport_->setSupportedVersions({quic::QuicVersion::QUIC_V1});
    transport_->setHostname(dns);
    const auto port = cfg("peer_port");
    transport_->addNewPeerAddress(folly::SocketAddress(config_["peer_ip"].asString(), port));
    transport_->setLocalAddress(folly::SocketAddress(config_["bind_ip"].asString(), 0));
    authority_ = port == 443 ? dns : dns + ':' + std::to_string(port);
    log_.emplace(config_["events"].asString(), config_["identity"]);
    connectAt_ = now();
    if (connectAt_ >= stop_) {
      throw std::runtime_error("observation ended during startup");
    }
    sessionEvent(connectAt_);
    transport_->start(this, nullptr);
    if (!done_) {
      arm();
      evb_.loop();
    }
    // Stop counting before teardown. Drop only after stack callbacks unwind.
    wakeup_.cancelTimeout();
    if (hq_) {
      hq_->dropConnection("adapter finished");
    } else {
      transport_->setConnectionSetupCallback(nullptr);
      transport_->closeNow({});
    }
    transport_.reset();
    if (failure_) {
      std::rethrow_exception(failure_);
    }
    if (!done_) {
      throw std::runtime_error("event loop exited without terminal disposition");
    }
    return result_;
  }

 private:
  Ns cfg(const char* key) const { return config_[key].asInt(); }
  Ns now() const { return monotonic() - origin_; }
  const dynamic& object(size_t index) const { return config_["objects"][requests_[index]]; }
  dynamic flow() const { return bulk_ ? dynamic("f0") : dynamic(nullptr); }
  static std::string requestId(size_t index) { return "r" + std::to_string(index); }

  dynamic common() const {
    return dynamic::object("session_id", sid_)("connection_id", cid_)
        ("http_version", established_ ? dynamic("HTTP/3") : dynamic(nullptr))
        ("connection_ready_offset_ns", nullable(established_));
  }
  void sessionEvent(Ns at, const End* end = nullptr, dynamic extensions = dynamic::object()) {
    auto data = common();
    data.update(dynamic::object("scheduled_start_offset_ns", scheduled_)("eligible_start_offset_ns", nullptr)
        ("actual_start_offset_ns", connectAt_)("first_byte_offset_ns", nullable(first_))
        ("last_byte_offset_ns", nullable(last_))("end_offset_ns", end ? dynamic(end->at) : dynamic(nullptr))
        ("app_delivered_bytes", total_)("expected_bytes", expected_)("status", end ? end->status : "active")
        ("error", end && end->reason ? dynamic(end->reason) : dynamic(nullptr))("timeout_ns", connectTimeout_));
    log_->emit("session", at, std::move(data), std::move(extensions));
  }
  Request request() const {
    Request r;
    r.scheduled = index_ == 0 ? Time(scheduled_) : Time{};
    r.eligible = eligible_;
    if (!pageload_ && index_ != 0) {
      r.think = gaps_[index_ - 1].asInt();
    }
    if (pageload_) {
      r.eligible.reset();
    }
    return r;
  }
  const dynamic& metadata(size_t index) const { return config_["request_metadata"][index]; }
  dynamic requestExtensions(size_t index, const Request& r) const {
    dynamic ext = dynamic::object("stream_id", nullable(r.stream))("peer_bidi_credit", nullable(r.credit));
    if (pageload_) {
      ext.update(metadata(index));
    }
    return ext;
  }
  const dynamic& page() const { return config_["pages"][pageIndex_]; }
  Ns nextPageSlot() const {
    return readiness_ ? *readiness_ + page()["start_offset_ns"].asInt() : scheduled_;
  }
  void pageStart(Ns at) {
    late_ = readiness_ && previousPageEnd_ > nextPageSlot();
    pageStart_ = at;
    pageCompleted_ = 0;
    log_->emit("page_start", at, dynamic::object("session_id", sid_)("page_id", page()["page_id"])
        ("scheduled_start_offset_ns", nextPageSlot())("actual_start_offset_ns", at)("late", late_));
  }
  void pageEnd(Ns at, const char* status) {
    log_->emit("page_end", at, dynamic::object("session_id", sid_)("page_id", page()["page_id"])
        ("actual_start_offset_ns", *pageStart_)("end_offset_ns", at)("late", late_)("status", status)
        ("completed_objects", pageCompleted_)("total_objects", page()["object_count"]));
    pageStart_.reset();
  }
  void dispatchPage() {
    const auto when = eligible_;
    const auto& wave = page()["waves"][nextWave_++];
    for (size_t i = 0; i < wave["objects"].size() && !done_; ++i) {
      auto r = request();
      r.scheduled = nextPageSlot();
      r.eligible = when;
      dispatch(std::move(r));
    }
  }
  void pageObjectFinished(size_t index, Ns at, bool ok) {
    const auto& meta = metadata(index);
    const bool barrier = meta["wave"] == "W1" && config_["barrier_objects"][index].asBool();
    if (ok) {
      ++pageCompleted_;
    } else {
      hadTimeout_ = true;
      barrierFailed_ |= meta["wave"] == "W0" || barrier;
    }
    if (!barrierFailed_ && (nextWave_ == 1 || (nextWave_ == 2 && barrier && --barrierRemaining_ == 0))) {
      eligible_ = at;
    }
    if (!active_.empty() || !(barrierFailed_ || nextWave_ == 3)) {
      return;
    }
    const bool complete = pageCompleted_ == page()["object_count"].asInt();
    const End blocked{at, "not_started", "pageload_prerequisite_failed", 1};
    while (index_ < requests_.size() && metadata(index_)["page_id"] == page()["page_id"]) {
      auto r = request();
      requestEvent(index_++, r, at, &blocked, true);
    }
    pageEnd(at, complete ? "ok" : "error");
    if (!readiness_) {
      if (!complete) {
        finish({at, "error", "pageload_readiness_failed", 1});
        return;
      }
      readiness_ = at;
      stop_ = std::min(stop_, at + cfg("readiness_end_offset_ns"));
      const auto& pages = config_["pages"];
      const Time next = pages.size() > 1 ? Time(at + pages[1]["start_offset_ns"].asInt()) : Time{};
      sessionEvent(at, nullptr, dynamic::object("next_eligible_start_offset_ns", nullable(next)));
    }
    previousPageEnd_ = at;
    ++pageIndex_;
    if (pageIndex_ == config_["pages"].size()) {
      finish({at, hadTimeout_ ? "error" : "ok", hadTimeout_ ? "pageload_object_error" : nullptr, int(hadTimeout_)});
      return;
    }
    nextWave_ = 0;
    barrierFailed_ = false;
    barrierRemaining_ = page()["barrier_count"].asInt();
    eligible_ = std::max(at, nextPageSlot());
  }
  void requestEvent(size_t index, Request& r, Ns at, const End* end = nullptr, bool unissued = false) {
    auto data = common();
    data.update(dynamic::object("scheduled_start_offset_ns", nullable(r.scheduled))
        ("eligible_start_offset_ns", nullable(r.eligible))("actual_start_offset_ns", nullable(r.actual))
        ("first_byte_offset_ns", nullable(r.first))("last_byte_offset_ns", nullable(r.last))
        ("end_offset_ns", end && !unissued ? dynamic(end->at) : dynamic(nullptr))
        ("app_delivered_bytes", r.actual ? dynamic(r.total) : dynamic(nullptr))
        ("expected_bytes", object(index)["bytes"])("status", unissued ? "not_started" : end ? end->status : "active")
        ("error", end && end->reason ? dynamic(end->reason) : dynamic(nullptr))
        ("timeout_ns", requestTimeout_)("flow_id", flow()));
    if (bulk_) {
      log_->emit("flow", at, data);
    }
    data["request_id"] = requestId(index);
    data["request_index"] = static_cast<Ns>(index);
    data["think_time_ns"] = nullable(r.think);
    data["http_status"] = nullable(r.status);
    auto ext = requestExtensions(index, r);
    if (pageload_) {
      ext["stream_credit_left"] = nullable(r.credit);
    }
    if (end) {
      auto digest = r.actual ? dynamic(r.digest()) : dynamic(nullptr);
      if (pageload_) {
        ext["sha256_ok"] = r.actual && digest == object(index)["sha256"];
      }
      ext["body_sha256"] = std::move(digest);
    }
    log_->emit("request", at, std::move(data), std::move(ext));
  }
  Time progressAt(const Request& r) const {
    return r.total == r.reported ? Time{} : Time(r.lastReport.value_or(-interval_) + interval_);
  }
  void progress(Handler& r, Ns at, bool force = false) {
    const auto due = progressAt(r);
    if (due && (force || at >= *due)) {
      dynamic ext = dynamic::object();
      if (pageload_) {
        ext = requestExtensions(r.index, r);
        ext["cwnd_packets"] = nullptr;
      }
      log_->emit("progress", *r.last, dynamic::object("session_id", sid_)("flow_id", flow())
          ("request_id", requestId(r.index))("basis", "application_delivered")("cumulative_bytes", r.total),
          std::move(ext));
      r.lastReport = at;
      r.reported = r.total;
    }
  }
  End deadline() const {
    if (!established_ && connectAt_ + connectTimeout_ <= stop_) {
      return {connectAt_ + connectTimeout_, "timeout", "connection_setup_deadline", 1};
    }
    // Dispatch indices and actual start times increase together.
    if (!active_.empty()) {
      const auto at = *active_.begin()->second->actual + requestTimeout_;
      if (at <= stop_) {
        return {at, "timeout", "request_deadline", 1};
      }
    }
    return {stop_, "censored", "observation_horizon", 0};
  }
  bool checkStop(Ns at) {
    const auto end = deadline();
    if (pageload_ && std::string_view(end.reason) == "request_deadline") {
      if (at < stop_) {
        return false; // The application wakeup retires streams off the callback stack.
      }
      finish({stop_, "censored", "observation_horizon", 0});
      return true;
    }
    if (at >= end.at) {
      finish(end);
      return true;
    }
    return false;
  }
  void finish(End end) {
    done_ = true;
    result_ = end.code;
    wakeup_.cancelTimeout();
    for (auto& [index, r] : active_) {
      const Ns objectAt = *r->actual + requestTimeout_;
      const End timeout{objectAt, "timeout", "request_deadline", 1};
      const End& requestEnd = pageload_ && objectAt <= end.at ? timeout : end;
      progress(*r, requestEnd.at, true);
      requestEvent(index, *r, requestEnd.at, &requestEnd);
    }
    if (pageStart_) {
      pageEnd(end.at, end.code == 0 ? "censored" : "error");
    }
    for (; index_ < requests_.size(); ++index_) {
      auto r = request();
      requestEvent(index_, r, end.at, &end, true);
      eligible_.reset();
    }
    sessionEvent(end.at, &end);
    evb_.terminateLoopSoon();
  }
  template<class Fn> void guarded(Fn fn) noexcept {
    if (done_) {
      return;
    }
    try {
      const auto at = now();
      if (!checkStop(at)) {
        fn(at);
      }
    } catch (...) {
      failure_ = std::current_exception();
      done_ = true;
      evb_.terminateLoopSoon();
    }
  }
  void arm() {
    if (done_) {
      return;
    }
    // Folly AsyncTimeout is millisecond-based. Keep exact absolute ns targets
    // and round up only the wakeup; callbacks recheck the deadline before use.
    auto next = std::min(deadline().at, eligible_.value_or(stop_));
    for (const auto& [index, r] : active_) {
      next = std::min(next, progressAt(*r).value_or(stop_));
    }
    const auto remaining = std::max<Ns>(0, next - now());
    const auto delay = std::min<Ns>(60000, remaining / 1000000 + (remaining % 1000000 != 0));
    if (!wakeup_.scheduleTimeout(std::chrono::milliseconds(delay))) {
      throw std::runtime_error("cannot schedule application wakeup");
    }
  }
  bool timedOut(const Handler& r, Ns at) const {
    return pageload_ && r.actual && at >= *r.actual + requestTimeout_;
  }
  void onWakeup() noexcept {
    guarded([&](Ns at) {
      while (!done_ && !active_.empty() && timedOut(*active_.begin()->second, at)) {
        auto expired = active_.extract(active_.begin());
        auto& r = *expired.mapped();
        const End timeout{*r.actual + requestTimeout_, "timeout", "request_deadline", 1};
        progress(r, timeout.at, true);
        requestEvent(r.index, r, timeout.at, &timeout);
        // Disconnect callbacks before aborting; the handler stays alive until sendAbort returns.
        if (auto* txn = r.txn) {
          txn->setHandler(nullptr);
          txn->sendAbort(proxygen::ErrorCode::CANCEL);
        }
        if (!done_) {
          pageObjectFinished(r.index, timeout.at, false);
        }
      }
      if (done_) {
        return;
      }
      for (auto& [index, r] : active_) {
        progress(*r, at);
      }
      if (eligible_ && at >= *eligible_) {
        if (pageload_) {
          dispatchPage();
        } else {
          dispatch(request());
        }
      }
      arm();
    });
  }
  void dispatch(Request r) {
    proxygen::HTTPMessage message;
    message.setMethod(proxygen::HTTPMethod::GET);
    message.setURL(object(index_)["path"].asString());
    message.setSecure(true);
    message.getHeaders().set(proxygen::HTTP_HEADER_HOST, authority_);
    message.getHeaders().set(proxygen::HTTP_HEADER_ACCEPT_ENCODING, "identity");
    r.startHash();
    const auto at = now();
    if (checkStop(at)) {
      return;
    }
    if (!hq_ || !transport_->good()) {
      finish({at, "error", "quic_connection_lost", 1});
      return;
    }
    const auto entry = active_.emplace(index_, std::make_unique<Handler>(*this, index_, std::move(r))).first;
    auto& h = *entry->second;
    h.credit = transport_->getNumOpenableBidirectionalStreams();
    eligible_.reset();
    ++index_;
    if (*h.credit == 0 || !hq_->newTransaction(&h)) {
      const End end{at, "error", *h.credit == 0 ? "h3_peer_bidi_credit_exhausted" : "h3_admission_rejected",
                    *h.credit == 0 ? 2 : 1};
      requestEvent(h.index, h, at, &end);
      active_.erase(entry);
      finish(end);
      return;
    }
    h.actual = at;
    h.stream = h.txn->getID();
    if (pageload_ && !pageStart_) {
      pageStart(at);
    }
    requestEvent(h.index, h, at);
    h.txn->sendHeadersWithEOM(message);
  }

  void onConnectionSetupError(quic::QuicError error) noexcept override {
    guarded([&](Ns at) {
      std::cerr << "mvfst setup: " << error.message << '\n';
      finish({at, "error", "quic_connection_setup_error", 1});
    });
  }
  void onTransportReady() noexcept override {
    guarded([&](Ns at) {
      if (hq_ || established_) {
        finish({at, "error", "forbidden_reconnect", 2});
        return;
      }
      if (auto alpn = transport_->getAppProtocol(); !alpn || *alpn != "h3") {
        finish({at, "error", "unexpected_alpn", 1});
        return;
      }
      if (const auto* dir = std::getenv("TRP_MVFST_QLOGDIR")) {
        transport_->setQLogger(std::make_shared<RecoveryLog>(
            dir, quic::VantagePoint::Client, transport_->getLocalAddress().getPort()));
      }
      // The exact application deadline below is authoritative; avoid a shorter
      // per-transaction idle timeout in Proxygen. Zero disables its timer.
      hq_ = new proxygen::HQUpstreamSession(0ms, 0ms, nullptr, wangle::TransportInfo{}, this);
      hq_->setConnectCallback(this);
      transport_->setConnectionCallback(hq_);
      transport_->setConnectionSetupCallback(hq_);
      hq_->setSocket(transport_);
      hq_->startNow();
      if (replaySafe_) {
        hq_->onReplaySafe();
      }
      hq_->onTransportReady();
    });
  }
  void onReplaySafe() noexcept override {
    guarded([&](Ns at) {
      replaySafe_ = true;
      if (!h3Ready_) {
        return;
      }
      if (established_) {
        finish({at, "error", "forbidden_reconnect", 2});
        return;
      }
      const auto cc = transport_->getTransportInfo().congestionControlType;
      if (cc != quic::CongestionControlType::Cubic) {
        std::cerr << "mvfst live congestion controller: " << quic::congestionControlTypeToString(cc) << '\n';
        finish({at, "error", "mvfst_cubic_not_active", 2});
        return;
      }
      established_ = at;
      eligible_ = std::max(at, scheduled_);
      if (pageload_) {
        barrierRemaining_ = page()["barrier_count"].asInt();
      }
      sessionEvent(at, nullptr, dynamic::object("alpn", "h3")
          ("local_addr", transport_->getLocalAddress().describe())("peer_addr", transport_->getPeerAddress().describe())
          ("cc_algorithm", "cubic")("client_pacing", "mvfst_high_res_timer"));
      arm();
    });
  }
  void connectSuccess() noexcept override { h3Ready_ = true; }
  void connectError(quic::QuicError error) noexcept override { onConnectionSetupError(std::move(error)); }
  void onDestroy(const proxygen::HTTPSessionBase&) noexcept override {
    hq_ = nullptr;
    guarded([&](Ns at) { finish({at, "error", "quic_connection_lost", 1}); });
  }
  void onIngressError(const proxygen::HTTPSessionBase&, proxygen::ProxygenError) noexcept override {
    guarded([&](Ns at) { finish({at, "error", "h3_ingress_error", 1}); });
  }
  void headers(Handler& r, std::unique_ptr<proxygen::HTTPMessage> msg) noexcept {
    guarded([&](Ns at) {
      if (timedOut(r, at) || msg->getStatusCode() < 200) {
        return;
      }
      if (r.status) {
        finish({at, "error", "repeated_final_http_status", 1});
        return;
      }
      r.status = msg->getStatusCode();
      msg->getHeaders().forEachValueOfHeader(proxygen::HTTP_HEADER_CONTENT_ENCODING, [&](const std::string& value) {
        auto token = folly::StringPiece(value);
        while (!token.empty() && (token.front() == ' ' || token.front() == '\t')) {
          token.advance(1);
        }
        while (!token.empty() && (token.back() == ' ' || token.back() == '\t')) {
          token.subtract(1);
        }
        r.identity &= token.size() == 8 && strncasecmp(token.data(), "identity", 8) == 0;
        return false; // visit every explicit Content-Encoding field
      });
    });
  }
  void trailers(Handler& r, std::unique_ptr<proxygen::HTTPHeaders> headers) noexcept {
    guarded([&](Ns at) {
      if (!timedOut(r, at) && headers->exists(proxygen::HTTP_HEADER_CONTENT_ENCODING)) {
        finish({at, "error", "response_content_encoding", 1});
      }
    });
  }
  void body(Handler& r, std::unique_ptr<folly::IOBuf> chain) noexcept {
    guarded([&](Ns at) {
      if (timedOut(r, at)) {
        return;
      }
      if (!r.status) {
        finish({at, "error", "body_before_final_http_status", 1});
        return;
      }
      for (auto segment : *chain) {
        if (segment.empty()) {
          continue;
        }
        if (segment.size() > static_cast<uint64_t>(std::numeric_limits<Ns>::max() - total_) ||
            EVP_DigestUpdate(r.hash.get(), segment.data(), segment.size()) != 1) {
          throw std::runtime_error("body byte counter or SHA-256 update failed");
        }
        total_ += segment.size();
        r.total += segment.size();
        r.first = r.first.value_or(at);
        r.last = at;
        first_ = first_.value_or(at);
        last_ = at;
      }
      progress(r, at);
      if (bulk_ && !ready_ && r.first && r.status == 200 && r.identity) {
        ready_ = true;
        sessionEvent(at);
      }
      arm();
    });
  }
  void eom(Handler& r) noexcept {
    guarded([&](Ns at) {
      if (timedOut(r, at)) {
        return;
      }
      const auto& obj = object(r.index);
      const char* why = r.status != 200 ? "response_http_status"
          : !r.identity ? "response_content_encoding"
          : r.total != obj["bytes"].asInt() ? "response_size_mismatch" : nullptr;
      // Finalize a copy for validation; requestEvent finalizes the original.
      if (!why) {
        Request copy;
        copy.startHash();
        if (EVP_MD_CTX_copy_ex(copy.hash.get(), r.hash.get()) != 1) {
          throw std::runtime_error("SHA-256 copy failed");
        }
        if (copy.digest() != obj["sha256"].asString()) {
          why = "response_sha256_mismatch";
        }
      }
      const End end{at, why ? "error" : "ok", why, why ? 1 : 0};
      // The application response has ended. The old transaction may remain
      // alive for transport bookkeeping; it must not call the next request's
      // handler or delay its eligibility.
      r.txn->setHandler(nullptr);
      progress(r, at, true);
      requestEvent(r.index, r, at, &end);
      auto completed = active_.extract(r.index);
      if (why) {
        finish(end);
        return;
      }
      if (pageload_) {
        pageObjectFinished(r.index, at, true);
        arm();
        return;
      }
      if (index_ == requests_.size()) {
        finish(end);
        return;
      }
      eligible_ = at + gaps_[index_ - 1].asInt();
      if (!ready_) {
        ready_ = true;
        sessionEvent(at);
      }
      // Even for zero think time, let Proxygen unwind the EOM callback first.
      arm();
    });
  }
  void error(Handler& r, const proxygen::HTTPException& error) noexcept {
    guarded([&](Ns at) {
      if (timedOut(r, at)) {
        return;
      }
      std::cerr << "mvfst transaction: " << error.what() << '\n';
      finish({at, "error", "h3_transaction_error", 1});
    });
  }
  void goaway() noexcept {
    guarded([&](Ns at) { finish({at, "error", "h3_peer_goaway_no_reconnect", 1}); });
  }

  folly::EventBase evb_;
  Wakeup wakeup_{evb_, *this};
  dynamic config_;
  const dynamic& session_;
  const dynamic& requests_;
  const dynamic& gaps_;
  const Ns origin_;
  Ns stop_;
  const Ns connectTimeout_, requestTimeout_, interval_, scheduled_;
  const std::string sid_;
  const bool bulk_, pageload_;
  bool barrierFailed_{false}, hadTimeout_{false};
  const std::string cid_;
  std::string authority_;
  std::optional<Log> log_;
  std::shared_ptr<quic::QuicClientTransport> transport_;
  proxygen::HQUpstreamSession* hq_{nullptr};
  std::exception_ptr failure_;
  Time established_, eligible_, first_, last_;
  std::map<size_t, std::unique_ptr<Handler>> active_;
  Ns expected_{0}, total_{0}, connectAt_{0};
  size_t index_{0}, pageIndex_{0}, nextWave_{0}, barrierRemaining_{0};
  Ns previousPageEnd_{0};
  Time readiness_, pageStart_;
  Ns pageCompleted_{0};
  bool late_{false};
  int result_{2};
  bool replaySafe_{false}, h3Ready_{false}, ready_{false}, done_{false};
};
} // namespace

int main(int argc, char** argv) {
  const folly::Init init(&argc, &argv, folly::InitOptions{}.useGFlags(false));
  signal(SIGPIPE, SIG_IGN);
  try {
    if (argc != 3) {
      throw std::runtime_error("invoke through trp-mvfst-adapter");
    }
    std::ifstream input(argv[1]);
    if (!input) {
      throw std::runtime_error("cannot open normalized configuration");
    }
    close(std::stoi(argv[2]));
    const std::string json{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    return Worker(folly::parseJson(json)).run();
  } catch (const std::exception& error) {
    std::cerr << "trp-mvfst-worker: " << error.what() << '\n';
    return 2;
  }
}
