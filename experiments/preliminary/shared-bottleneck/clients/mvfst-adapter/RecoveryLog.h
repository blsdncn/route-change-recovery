#pragma once

#include <quic/logging/QLoggerCommon.h>

#include <cstdlib>
#include <fstream>
#include <stdexcept>
#include <string>
#include <string_view>

// Adapter-local projection of mvfst's qlogger, on the shared CLOCK_MONOTONIC.
class RecoveryLog final : public quic::QLoggerCommon {
 public:
  using quic::QLoggerCommon::addPacket;
  RecoveryLog(const char* dir, quic::VantagePoint role, uint16_t port)
      : QLoggerCommon(role, quic::kHTTP3ProtocolType),
        file_(std::string(dir) + '/' +
              (role == quic::VantagePoint::Client ? "h1-" : "h8-") +
              std::to_string(port) + ".mvfst.jsonl") {
    if (!file_) {
      throw std::runtime_error("cannot open mvfst recovery log");
    }
    emit("[0,\"mvfst-recovery-v1\"]");
  }

  void addPacket(const quic::RegularQuicPacket& packet, uint64_t) override {
    if (!packet.header.asShort()) { return; }
    for (const auto& frame : packet.frames) {
      if (const auto* stream = frame.asReadStreamFrame()) {
        streamRow("rx", packet.header.getPacketSequenceNum(), stream->streamId,
                  stream->offset, stream->data ? stream->data->computeChainDataLength() : 0);
      }
    }
  }

  void addPacket(const quic::RegularQuicWritePacket& packet, uint64_t) override {
    if (!packet.header.asShort()) { return; }
    for (const auto& frame : packet.frames) {
      if (const auto* stream = frame.asWriteStreamFrame()) {
        streamRow("tx", packet.header.getPacketSequenceNum(), stream->streamId,
                  stream->offset, stream->len);
      }
    }
  }

  void addTransportStateUpdate(std::string update) override {
    constexpr std::string_view prefix = "trp_pto_packet:";
    if (remaining_ && update.starts_with(prefix)) {
      emit('[' + std::to_string(micros()) + ",\"probe\"," + update.substr(prefix.size()) + ']');
    }
  }

 private:
  static int64_t micros() {
    return std::chrono::duration_cast<std::chrono::microseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
  }

  void streamRow(const char* kind, uint64_t pn, uint64_t stream, uint64_t offset, uint64_t bytes) {
    if (remaining_ == 0 || stream % 4 != 0 || bytes == 0) { return; }
    emit('[' + std::to_string(micros()) + ",\"" + kind + "\"," + std::to_string(pn) +
         ',' + std::to_string(stream) + ',' + std::to_string(offset) + ',' + std::to_string(bytes) + ']');
  }

  void logTrace(std::unique_ptr<quic::QLogEvent> event) override {
    if (remaining_ == 0 || !event || event->eventType != quic::QLogEventType::LossAlarm) { return; }
    const auto& alarm = static_cast<const quic::QLogLossAlarmEvent&>(*event);
    if (alarm.type == quic::kPtoAlarm) {
      emit('[' + std::to_string(alarm.refTime.count()) + ",\"pto\"," +
           std::to_string(alarm.alarmCount) + ',' + std::to_string(alarm.largestSent) + ']');
    }
  }

  void emit(const std::string& row) {
    if (row.size() + 64 > remaining_) {
      file_ << '[' << micros() << ",\"truncated\"]\n" << std::flush;
      remaining_ = 0;
      return;
    }
    file_ << row << '\n' << std::flush;
    remaining_ -= row.size() + 1;
  }

  std::ofstream file_;
  size_t remaining_{1'500'000};
};
