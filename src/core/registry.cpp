#include "pl/registry.hpp"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>

#if defined(_WIN32)
  #ifndef WIN32_LEAN_AND_MEAN
    #define WIN32_LEAN_AND_MEAN
  #endif
  #include <windows.h>
#else
  #include <dlfcn.h>
#endif

namespace pl {

ProviderRegistry::RegisteredEntry::~RegisteredEntry() {
    if (desc.shutdown) {
        desc.shutdown(desc.provider_ctx);
    }
    if (native_module) {
#if defined(_WIN32)
        FreeLibrary(static_cast<HMODULE>(native_module));
#else
        dlclose(native_module);
#endif
        native_module = nullptr;
    }
}

namespace {

constexpr size_t kMaxPluginStringCap = 4u * 1024u * 1024u;

/* Bounded, growing string-buffer call helper: checks out_len <= cap and retries once on BUFFER_TOO_SMALL */
template <typename Fn>
int32_t call_growing_str(size_t initial_cap, std::string& out, Fn&& fn) {
    size_t cap = std::min(initial_cap, kMaxPluginStringCap);
    for (int attempt = 0; attempt < 2; ++attempt) {
        out.assign(cap, '\0');
        size_t len = cap;
        int32_t rc = fn(out.data(), &len);
        if (rc == PL_OK) {
            if (len > cap) {
                out.clear();
                return PL_ERR_PROTOCOL;
            }
            out.resize(len);
            return PL_OK;
        }
        if (rc == PL_ERR_BUFFER_TOO_SMALL && attempt == 0 && len > cap && len <= kMaxPluginStringCap) {
            cap = len;
            continue;
        }
        out.clear();
        return rc;
    }
    out.clear();
    return PL_ERR_BUFFER_TOO_SMALL;
}

uint32_t clamp_deadline_ms(Deadline deadline) noexcept {
    uint32_t rem = deadline.remaining_ms();
    return rem == 0u ? 1u : rem;
}

/* Bridge from C PlProviderDescriptorV1 vtables into orthogonal C++23 capability interfaces */
class PluginDeviceAdapter final
    : public IDevice,
      public IStream,
      public IDatagram,
      public IMessage,
      public IWriteOnlySink,
      public IUsbEndpoint,
      public IGattAttribute,
      public IRawFrame,
      public IManagement {
public:
    PluginDeviceAdapter(std::shared_ptr<ProviderRegistry::RegisteredEntry> entry,
                        PlTransportHandle handle, DeviceIdentity id)
        : entry_(std::move(entry)), desc_(entry_->desc), handle_(handle), identity_(std::move(id)) {
        if (desc_.capabilities) {
            for (size_t i = 0; desc_.capabilities[i] != nullptr; ++i) {
                instance_caps_.emplace_back(desc_.capabilities[i]);
            }
        }
        refresh_identity();
    }

    ~PluginDeviceAdapter() override {
        if (handle_) {
            if (desc_.device_vtable && desc_.device_vtable->close) {
                desc_.device_vtable->close(handle_);
            }
            if (desc_.destroy_instance) {
                desc_.destroy_instance(desc_.provider_ctx, handle_);
            }
            handle_ = nullptr;
        }
        /* entry_ is destroyed AFTER handle_ is closed/destroyed, preventing plugin unload UAF */
    }

    static bool stop_token_check(void* ctx) {
        auto* tok = static_cast<std::stop_token*>(ctx);
        return tok && tok->stop_requested();
    }

    const DeviceIdentity& identity() const noexcept override { return identity_; }

    ConnectionState state() const noexcept override {
        if (!handle_ || !desc_.device_vtable || !desc_.device_vtable->get_state) {
            return ConnectionState::Disconnected;
        }
        int32_t s = desc_.device_vtable->get_state(handle_);
        switch (s) {
            case 1: return ConnectionState::Connected;
            case 2: return ConnectionState::ConnectedUnverified;
            case 3: return ConnectionState::Faulted;
            default: return ConnectionState::Disconnected;
        }
    }

    std::vector<std::string> capabilities() const override {
        if (!instance_caps_.empty()) return instance_caps_;
        std::vector<std::string> out;
        if (desc_.capabilities) {
            for (size_t i = 0; desc_.capabilities[i] != nullptr; ++i) {
                out.emplace_back(desc_.capabilities[i]);
            }
        }
        return out;
    }

    VoidResult open(Deadline deadline, std::stop_token stop) override {
        if (!desc_.device_vtable || !desc_.device_vtable->open) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "Provider missing device.open", desc_.provider_id, "open"));
        }
        if (deadline.expired()) {
            return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired before open", desc_.provider_id, "open"));
        }
        int64_t os_err = 0;
        int32_t rc = desc_.device_vtable->open(handle_, clamp_deadline_ms(deadline), &stop_token_check, &stop, &os_err);
        if (rc != PL_OK) {
            return std::unexpected(Error::from_status(rc, "Provider open failed", desc_.provider_id, "open", os_err));
        }
        refresh_identity();
        return {};
    }

    VoidResult close() override {
        if (!desc_.device_vtable || !desc_.device_vtable->close) return {};
        int32_t rc = desc_.device_vtable->close(handle_);
        if (rc != PL_OK) {
            return std::unexpected(Error::from_status(rc, "Provider close failed", desc_.provider_id, "close"));
        }
        return {};
    }

    VoidResult reset(Deadline deadline) override {
        if (!desc_.device_vtable || !desc_.device_vtable->reset) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "Reset unsupported", desc_.provider_id, "reset"));
        }
        if (deadline.expired()) {
            return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired before reset", desc_.provider_id, "reset"));
        }
        int64_t os_err = 0;
        int32_t rc = desc_.device_vtable->reset(handle_, clamp_deadline_ms(deadline), &os_err);
        if (rc != PL_OK) {
            return std::unexpected(Error::from_status(rc, "Provider reset failed", desc_.provider_id, "reset", os_err));
        }
        return {};
    }

    ICapability* query_capability(std::string_view name) noexcept override {
        if (name == cap::kDevice) return static_cast<IDevice*>(this);
        if (!instance_allows(name)) return nullptr;
        if (name == cap::kStream && desc_.stream_vtable) return static_cast<IStream*>(this);
        if (name == cap::kDatagram && desc_.datagram_vtable) return static_cast<IDatagram*>(this);
        if (name == cap::kMessage && desc_.message_vtable) return static_cast<IMessage*>(this);
        if (name == cap::kWriteOnlySink && desc_.sink_vtable) return static_cast<IWriteOnlySink*>(this);
        if (name == cap::kUsbEndpoint && (desc_.usb_vtable || desc_.usb_vtable_v2)) return static_cast<IUsbEndpoint*>(this);
        if (name == cap::kGattAttribute && desc_.gatt_vtable) return static_cast<IGattAttribute*>(this);
        if (name == cap::kRawFrame && desc_.frame_vtable) return static_cast<IRawFrame*>(this);
        if (name == cap::kManagement && desc_.management_vtable) return static_cast<IManagement*>(this);
        return nullptr;
    }

    /* IStream */
    Result<size_t> write(std::span<const std::byte> data, Deadline deadline, std::stop_token stop) override {
        if (!desc_.stream_vtable || !desc_.stream_vtable->write || !instance_allows(cap::kStream)) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No stream.write", desc_.provider_id, "write"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "write"));
        size_t written = 0;
        int64_t os_err = 0;
        int32_t rc = desc_.stream_vtable->write(handle_, reinterpret_cast<const uint8_t*>(data.data()), data.size(),
                                                &written, clamp_deadline_ms(deadline), &stop_token_check, &stop, &os_err);
        if (rc != PL_OK) {
            return std::unexpected(Error::from_status(rc, "Stream write failed", desc_.provider_id, "write", os_err));
        }
        if (written > data.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Provider reported written > data.size()", desc_.provider_id, "write"));
        return written;
    }

    Result<size_t> read(std::span<std::byte> buf, Deadline deadline, std::stop_token stop) override {
        if (!desc_.stream_vtable || !desc_.stream_vtable->read || !instance_allows(cap::kStream)) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No stream.read", desc_.provider_id, "read"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "read"));
        size_t nread = 0;
        int64_t os_err = 0;
        int32_t rc = desc_.stream_vtable->read(handle_, reinterpret_cast<uint8_t*>(buf.data()), buf.size(),
                                               &nread, clamp_deadline_ms(deadline), &stop_token_check, &stop, &os_err);
        if (rc != PL_OK) {
            return std::unexpected(Error::from_status(rc, "Stream read failed", desc_.provider_id, "read", os_err));
        }
        if (nread > buf.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Provider reported read > buf.size()", desc_.provider_id, "read"));
        return nread;
    }

    VoidResult drain(Deadline deadline, std::stop_token stop) override {
        if (!desc_.stream_vtable || !desc_.stream_vtable->drain) return {};
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "drain"));
        int64_t os_err = 0;
        int32_t rc = desc_.stream_vtable->drain(handle_, clamp_deadline_ms(deadline), &stop_token_check, &stop, &os_err);
        if (rc != PL_OK) {
            return std::unexpected(Error::from_status(rc, "Stream drain failed", desc_.provider_id, "drain", os_err));
        }
        return {};
    }

    VoidResult flush() override {
        if (!desc_.stream_vtable || !desc_.stream_vtable->flush) return {};
        int64_t os_err = 0;
        int32_t rc = desc_.stream_vtable->flush(handle_, &os_err);
        if (rc != PL_OK) {
            return std::unexpected(Error::from_status(rc, "Stream flush failed", desc_.provider_id, "flush", os_err));
        }
        return {};
    }

    Result<size_t> available_bytes() const override {
        if (!desc_.stream_vtable || !desc_.stream_vtable->available) return size_t{0};
        size_t avail = 0;
        int32_t rc = desc_.stream_vtable->available(handle_, &avail);
        if (rc != PL_OK) {
            return std::unexpected(Error::from_status(rc, "Stream available failed", desc_.provider_id, "available"));
        }
        return avail;
    }

    /* IDatagram */
    Result<size_t> send_to(std::span<const std::byte> data, std::string_view peer, Deadline deadline, std::stop_token) override {
        if (!desc_.datagram_vtable || !desc_.datagram_vtable->send_to || !instance_allows(cap::kDatagram)) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No datagram.send_to", desc_.provider_id, "send_to"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "send_to"));
        std::string p(peer);
        int64_t os_err = 0;
        int32_t rc = desc_.datagram_vtable->send_to(handle_, reinterpret_cast<const uint8_t*>(data.data()), data.size(),
                                                    p.c_str(), clamp_deadline_ms(deadline), &os_err);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "Datagram send failed", desc_.provider_id, "send_to", os_err));
        return data.size();
    }

    Result<std::pair<size_t, std::string>> recv_from(std::span<std::byte> buf, Deadline deadline, std::stop_token) override {
        if (!desc_.datagram_vtable || !desc_.datagram_vtable->recv_from || !instance_allows(cap::kDatagram)) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No datagram.recv_from", desc_.provider_id, "recv_from"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "recv_from"));
        size_t n = 0;
        char peer[256] = {};
        int64_t os_err = 0;
        int32_t rc = desc_.datagram_vtable->recv_from(handle_, reinterpret_cast<uint8_t*>(buf.data()), buf.size(),
                                                      &n, peer, sizeof(peer), clamp_deadline_ms(deadline), &os_err);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "Datagram recv failed", desc_.provider_id, "recv_from", os_err));
        if (n > buf.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Datagram recv overflow", desc_.provider_id, "recv_from"));
        peer[sizeof(peer) - 1] = '\0';
        return std::make_pair(n, std::string(peer));
    }

    size_t max_datagram_size() const noexcept override {
        return (desc_.datagram_vtable && desc_.datagram_vtable->max_datagram_size)
             ? desc_.datagram_vtable->max_datagram_size(handle_) : 1472u;
    }

    /* IMessage */
    Result<MessageResponse> transact(const MessageRequest& req, Deadline deadline, std::stop_token) override {
        if (!desc_.message_vtable || !desc_.message_vtable->transact) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No message.transact", desc_.provider_id, "transact"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "transact"));
        std::string req_meta = req.metadata.dump();
        std::string resp_meta(4096, '\0');
        size_t meta_len = resp_meta.size();
        std::vector<uint8_t> resp_body(65536);
        size_t body_len = resp_body.size();
        int64_t os_err = 0;
        int32_t rc = desc_.message_vtable->transact(handle_, req_meta.c_str(),
            reinterpret_cast<const uint8_t*>(req.body.data()), req.body.size(),
            resp_meta.data(), &meta_len, resp_body.data(), &body_len, clamp_deadline_ms(deadline), &os_err);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "Message transact failed", desc_.provider_id, "transact", os_err));
        if (meta_len > resp_meta.size() || body_len > resp_body.size()) {
            return std::unexpected(Error::make(ErrorCode::Protocol, "Provider reported invalid message lengths", desc_.provider_id, "transact"));
        }
        resp_meta.resize(meta_len);
        MessageResponse mr;
        if (auto parsed = parse_json(resp_meta); parsed) mr.metadata = std::move(*parsed);
        mr.body.resize(body_len);
        if (body_len > 0) std::memcpy(mr.body.data(), resp_body.data(), body_len);
        return mr;
    }

    /* IWriteOnlySink */
    Result<size_t> write_sink(std::span<const std::byte> data, Deadline deadline, std::stop_token stop) override {
        if (!desc_.sink_vtable || !desc_.sink_vtable->write_sink) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No sink.write_sink", desc_.provider_id, "write_sink"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "write_sink"));
        size_t written = 0;
        int64_t os_err = 0;
        int32_t rc = desc_.sink_vtable->write_sink(handle_, reinterpret_cast<const uint8_t*>(data.data()), data.size(),
                                                   &written, clamp_deadline_ms(deadline), &stop_token_check, &stop, &os_err);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "Sink write failed", desc_.provider_id, "write_sink", os_err));
        if (written > data.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "Provider sink written overflow", desc_.provider_id, "write_sink"));
        return written;
    }

    VoidResult drain_sink(Deadline deadline, std::stop_token stop) override {
        if (!desc_.sink_vtable || !desc_.sink_vtable->drain_sink) return {};
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "drain_sink"));
        int64_t os_err = 0;
        int32_t rc = desc_.sink_vtable->drain_sink(handle_, clamp_deadline_ms(deadline), &stop_token_check, &stop, &os_err);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "Sink drain failed", desc_.provider_id, "drain_sink", os_err));
        return {};
    }

    /* IUsbEndpoint */
    Result<JsonValue> descriptors() const override {
        auto fn = (desc_.usb_vtable_v2 && desc_.usb_vtable_v2->get_descriptors_json)
                      ? desc_.usb_vtable_v2->get_descriptors_json
                      : (desc_.usb_vtable ? desc_.usb_vtable->get_descriptors_json : nullptr);
        if (!fn) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No usb.descriptors", desc_.provider_id, "descriptors"));
        }
        std::string buf;
        int32_t rc = call_growing_str(8192, buf, [&](char* p, size_t* l) {
            return fn(handle_, p, l);
        });
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "USB descriptors failed", desc_.provider_id, "descriptors"));
        return parse_json(buf);
    }

    VoidResult claim_interface(uint8_t iface_num, uint8_t alt_setting) override {
        auto fn = (desc_.usb_vtable_v2 && desc_.usb_vtable_v2->claim_interface)
                      ? desc_.usb_vtable_v2->claim_interface
                      : (desc_.usb_vtable ? desc_.usb_vtable->claim_interface : nullptr);
        if (!fn) return {};
        int32_t rc = fn(handle_, iface_num, alt_setting);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "USB claim_interface failed", desc_.provider_id, "claim_interface"));
        return {};
    }

    VoidResult release_interface(uint8_t iface_num) override {
        auto fn = (desc_.usb_vtable_v2 && desc_.usb_vtable_v2->release_interface)
                      ? desc_.usb_vtable_v2->release_interface
                      : (desc_.usb_vtable ? desc_.usb_vtable->release_interface : nullptr);
        if (!fn) return {};
        int32_t rc = fn(handle_, iface_num);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "USB release_interface failed", desc_.provider_id, "release_interface"));
        return {};
    }

    Result<size_t> control_transfer(const UsbControlSetup& setup, std::span<std::byte> data, Deadline deadline, std::stop_token stop) override {
        const bool has_v2 = desc_.usb_vtable_v2 && desc_.usb_vtable_v2->control_transfer;
        const bool has_v1 = desc_.usb_vtable && desc_.usb_vtable->control_transfer;
        if (!has_v2 && !has_v1) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No usb.control_transfer", desc_.provider_id, "control_transfer"));
        }
        /* Prevent buffer overflow when setup.w_length exceeds caller span */
        if (setup.w_length > data.size()) {
            return std::unexpected(Error::make(ErrorCode::InvalidArg, "USB control_transfer w_length exceeds data buffer size", desc_.provider_id, "control_transfer"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "control_transfer"));
        size_t actual = 0;
        int64_t os_err = 0;
        int32_t rc = PL_OK;
        if (has_v2) {
            rc = desc_.usb_vtable_v2->control_transfer(handle_, setup.bm_request_type, setup.b_request,
                                                       setup.w_value, setup.w_index,
                                                       reinterpret_cast<uint8_t*>(data.data()), setup.w_length,
                                                       &actual, clamp_deadline_ms(deadline),
                                                       &stop_token_check, &stop, &os_err);
        } else {
            if (stop.stop_requested()) return std::unexpected(Error::make(ErrorCode::Cancelled, "USB control transfer cancelled", desc_.provider_id, "control_transfer"));
            rc = desc_.usb_vtable->control_transfer(handle_, setup.bm_request_type, setup.b_request,
                                                    setup.w_value, setup.w_index,
                                                    reinterpret_cast<uint8_t*>(data.data()), setup.w_length,
                                                    &actual, clamp_deadline_ms(deadline), &os_err);
        }
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "USB control transfer failed", desc_.provider_id, "control_transfer", os_err));
        if (actual > setup.w_length) return std::unexpected(Error::make(ErrorCode::Protocol, "USB control actual > w_length", desc_.provider_id, "control_transfer"));
        return actual;
    }

    Result<size_t> bulk_transfer(uint8_t endpoint, std::span<std::byte> data, Deadline deadline, std::stop_token stop) override {
        const bool has_v2 = desc_.usb_vtable_v2 && desc_.usb_vtable_v2->bulk_transfer;
        const bool has_v1 = desc_.usb_vtable && desc_.usb_vtable->bulk_transfer;
        if (!has_v2 && !has_v1) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No usb.bulk_transfer", desc_.provider_id, "bulk_transfer"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "bulk_transfer"));
        size_t actual = 0;
        int64_t os_err = 0;
        int32_t rc = PL_OK;
        if (has_v2) {
            rc = desc_.usb_vtable_v2->bulk_transfer(handle_, endpoint, reinterpret_cast<uint8_t*>(data.data()),
                                                    data.size(), &actual, clamp_deadline_ms(deadline),
                                                    &stop_token_check, &stop, &os_err);
        } else {
            if (stop.stop_requested()) return std::unexpected(Error::make(ErrorCode::Cancelled, "USB bulk transfer cancelled", desc_.provider_id, "bulk_transfer"));
            rc = desc_.usb_vtable->bulk_transfer(handle_, endpoint, reinterpret_cast<uint8_t*>(data.data()),
                                                 data.size(), &actual, clamp_deadline_ms(deadline), &os_err);
        }
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "USB bulk transfer failed", desc_.provider_id, "bulk_transfer", os_err));
        if (actual > data.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "USB bulk actual > data.size()", desc_.provider_id, "bulk_transfer"));
        return actual;
    }

    Result<size_t> interrupt_transfer(uint8_t endpoint, std::span<std::byte> data, Deadline deadline, std::stop_token stop) override {
        const bool has_v2 = desc_.usb_vtable_v2 && desc_.usb_vtable_v2->interrupt_transfer;
        const bool has_v1 = desc_.usb_vtable && desc_.usb_vtable->interrupt_transfer;
        if (!has_v2 && !has_v1) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No usb.interrupt_transfer", desc_.provider_id, "interrupt_transfer"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "interrupt_transfer"));
        size_t actual = 0;
        int64_t os_err = 0;
        int32_t rc = PL_OK;
        if (has_v2) {
            rc = desc_.usb_vtable_v2->interrupt_transfer(handle_, endpoint, reinterpret_cast<uint8_t*>(data.data()),
                                                         data.size(), &actual, clamp_deadline_ms(deadline),
                                                         &stop_token_check, &stop, &os_err);
        } else {
            if (stop.stop_requested()) return std::unexpected(Error::make(ErrorCode::Cancelled, "USB interrupt transfer cancelled", desc_.provider_id, "interrupt_transfer"));
            rc = desc_.usb_vtable->interrupt_transfer(handle_, endpoint, reinterpret_cast<uint8_t*>(data.data()),
                                                      data.size(), &actual, clamp_deadline_ms(deadline), &os_err);
        }
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "USB interrupt transfer failed", desc_.provider_id, "interrupt_transfer", os_err));
        if (actual > data.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "USB interrupt actual > data.size()", desc_.provider_id, "interrupt_transfer"));
        return actual;
    }

    VoidResult clear_halt(uint8_t endpoint) override {
        auto fn = (desc_.usb_vtable_v2 && desc_.usb_vtable_v2->clear_halt)
                      ? desc_.usb_vtable_v2->clear_halt
                      : (desc_.usb_vtable ? desc_.usb_vtable->clear_halt : nullptr);
        if (!fn) return {};
        int64_t os_err = 0;
        int32_t rc = fn(handle_, endpoint, &os_err);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "USB clear_halt failed", desc_.provider_id, "clear_halt", os_err));
        return {};
    }

    /* IGattAttribute */
    Result<JsonValue> discover_services(Deadline deadline) override {
        if (!desc_.gatt_vtable || !desc_.gatt_vtable->discover_services_json) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No gatt.discover_services", desc_.provider_id, "discover_services"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "discover_services"));
        std::string buf;
        int32_t rc = call_growing_str(16384, buf, [&](char* p, size_t* l) {
            return desc_.gatt_vtable->discover_services_json(handle_, p, l, clamp_deadline_ms(deadline));
        });
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "GATT discover failed", desc_.provider_id, "discover_services"));
        return parse_json(buf);
    }

    Result<std::vector<std::byte>> read_char(std::string_view svc, std::string_view ch, Deadline deadline) override {
        if (!desc_.gatt_vtable || !desc_.gatt_vtable->read_char) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No gatt.read_char", desc_.provider_id, "read_char"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "read_char"));
        std::string s(svc), c(ch);
        std::vector<uint8_t> tmp(512);
        size_t len = tmp.size();
        int64_t os_err = 0;
        int32_t rc = desc_.gatt_vtable->read_char(handle_, s.c_str(), c.c_str(), tmp.data(), &len, clamp_deadline_ms(deadline), &os_err);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "GATT read_char failed", desc_.provider_id, "read_char", os_err));
        if (len > tmp.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "GATT read_char overflow", desc_.provider_id, "read_char"));
        std::vector<std::byte> out(len);
        if (len > 0) std::memcpy(out.data(), tmp.data(), len);
        return out;
    }

    VoidResult write_char(std::string_view svc, std::string_view ch, std::span<const std::byte> data,
                          bool with_response, Deadline deadline) override {
        if (!desc_.gatt_vtable || !desc_.gatt_vtable->write_char) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No gatt.write_char", desc_.provider_id, "write_char"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "write_char"));
        std::string s(svc), c(ch);
        int64_t os_err = 0;
        int32_t rc = desc_.gatt_vtable->write_char(handle_, s.c_str(), c.c_str(),
                                                   reinterpret_cast<const uint8_t*>(data.data()), data.size(),
                                                   with_response, clamp_deadline_ms(deadline), &os_err);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "GATT write_char failed", desc_.provider_id, "write_char", os_err));
        return {};
    }

    Result<GattNotification> poll_notification(Deadline deadline, std::stop_token) override {
        if (!desc_.gatt_vtable || !desc_.gatt_vtable->poll_notification) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No gatt.poll_notification", desc_.provider_id, "poll_notification"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "poll_notification"));
        char uuid[64] = {};
        std::vector<uint8_t> tmp(512);
        size_t len = tmp.size();
        int32_t rc = desc_.gatt_vtable->poll_notification(handle_, uuid, sizeof(uuid), tmp.data(), &len, clamp_deadline_ms(deadline));
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "GATT poll_notification failed", desc_.provider_id, "poll_notification"));
        if (len > tmp.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "GATT notification overflow", desc_.provider_id, "poll_notification"));
        uuid[sizeof(uuid) - 1] = '\0';
        GattNotification n;
        n.characteristic_uuid = uuid;
        n.payload.resize(len);
        if (len > 0) std::memcpy(n.payload.data(), tmp.data(), len);
        return n;
    }

    Result<GattSecurityState> security_state() const override {
        if (!desc_.gatt_vtable || !desc_.gatt_vtable->get_security_level) {
            return GattSecurityState{};
        }
        GattSecurityState st;
        int32_t rc = desc_.gatt_vtable->get_security_level(handle_, &st.security_level, &st.encrypted, &st.authenticated);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "GATT security_state failed", desc_.provider_id, "security_state"));
        st.bonded = st.encrypted;
        return st;
    }

    VoidResult replace_bond(Deadline deadline) override {
        if (!desc_.gatt_vtable || !desc_.gatt_vtable->replace_bond) return {};
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "replace_bond"));
        int64_t os_err = 0;
        int32_t rc = desc_.gatt_vtable->replace_bond(handle_, clamp_deadline_ms(deadline), &os_err);
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "GATT replace_bond failed", desc_.provider_id, "replace_bond", os_err));
        return {};
    }

    uint16_t gatt_mtu() const noexcept override { return 247u; }

    /* IRawFrame */
    VoidResult send_frame(std::span<const std::byte> frame, uint16_t vlan_tci, Deadline deadline) override {
        if (!desc_.frame_vtable || !desc_.frame_vtable->send_frame) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No frame.send_frame", desc_.provider_id, "send_frame"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "send_frame"));
        int32_t rc = desc_.frame_vtable->send_frame(handle_, reinterpret_cast<const uint8_t*>(frame.data()), frame.size(), vlan_tci, clamp_deadline_ms(deadline));
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "send_frame failed", desc_.provider_id, "send_frame"));
        return {};
    }

    Result<std::pair<std::vector<std::byte>, uint16_t>> recv_frame(Deadline deadline, std::stop_token) override {
        if (!desc_.frame_vtable || !desc_.frame_vtable->recv_frame) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No frame.recv_frame", desc_.provider_id, "recv_frame"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "recv_frame"));
        std::vector<uint8_t> tmp(9022);
        size_t len = 0;
        uint16_t vlan = 0;
        int32_t rc = desc_.frame_vtable->recv_frame(handle_, tmp.data(), tmp.size(), &len, &vlan, clamp_deadline_ms(deadline));
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "recv_frame failed", desc_.provider_id, "recv_frame"));
        if (len > tmp.size()) return std::unexpected(Error::make(ErrorCode::Protocol, "recv_frame overflow", desc_.provider_id, "recv_frame"));
        std::vector<std::byte> out(len);
        if (len > 0) std::memcpy(out.data(), tmp.data(), len);
        return std::make_pair(std::move(out), vlan);
    }

    uint32_t frame_mtu() const noexcept override {
        return (desc_.frame_vtable && desc_.frame_vtable->mtu) ? desc_.frame_vtable->mtu(handle_) : 1500u;
    }

    /* IManagement */
    Result<JsonValue> query(std::string_view action, const JsonValue& args, Deadline deadline) override {
        if (!desc_.management_vtable || !desc_.management_vtable->query_json) {
            return std::unexpected(Error::make(ErrorCode::Unsupported, "No management.query", desc_.provider_id, "query"));
        }
        if (deadline.expired()) return std::unexpected(Error::make(ErrorCode::Timeout, "Deadline expired", desc_.provider_id, "query"));
        std::string act(action);
        std::string arg_str = args.dump();
        std::string buf;
        int32_t rc = call_growing_str(32768, buf, [&](char* p, size_t* l) {
            return desc_.management_vtable->query_json(handle_, act.c_str(), arg_str.c_str(), p, l, clamp_deadline_ms(deadline));
        });
        if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "management.query failed", desc_.provider_id, "query"));
        return parse_json(buf);
    }

private:
    bool instance_allows(std::string_view cap_name) const noexcept {
        /* Default-deny when no instance or provider capabilities are declared */
        if (instance_caps_.empty()) return false;
        for (const auto& c : instance_caps_) {
            if (c == cap_name) return true;
        }
        return false;
    }

    void refresh_identity() {
        if (!desc_.device_vtable || !desc_.device_vtable->get_info_json) return;
        std::string buf;
        if (call_growing_str(8192, buf, [&](char* p, size_t* l) {
                return desc_.device_vtable->get_info_json(handle_, p, l);
            }) == PL_OK) {
            if (auto j = parse_json(buf); j && j->is_object()) {
                if (auto* v = j->find("display_name"); v && v->is_string()) identity_.display_name = v->as_string();
                if (auto* v = j->find("manufacturer"); v && v->is_string()) identity_.manufacturer = v->as_string();
                if (auto* v = j->find("model"); v && v->is_string()) identity_.model = v->as_string();
                if (auto* v = j->find("serial_number"); v && v->is_string()) identity_.serial_number = v->as_string();
                if (auto* v = j->find("usb_vid"); v && v->is_int()) identity_.usb_vid = static_cast<uint16_t>(v->as_int());
                if (auto* v = j->find("usb_pid"); v && v->is_int()) identity_.usb_pid = static_cast<uint16_t>(v->as_int());
                if (auto* v = j->find("topology_key"); v && v->is_string()) identity_.topology_key = v->as_string();
                if (auto* v = j->find("ieee1284_id"); v && v->is_string()) identity_.ieee1284_id = v->as_string();
                if (auto* v = j->find("is_virtual"); v && v->is_bool()) identity_.is_virtual = v->as_bool();
                if (auto* v = j->find("fidelity"); v && v->is_string()) {
                    std::string_view fs = v->as_string();
                    if (fs == "V1") identity_.fidelity = FidelityLevel::V1;
                    else if (fs == "V2") identity_.fidelity = FidelityLevel::V2;
                    else if (fs == "V3") identity_.fidelity = FidelityLevel::V3;
                    else if (fs == "V4") identity_.fidelity = FidelityLevel::V4;
                    else if (fs == "V5") identity_.fidelity = FidelityLevel::V5;
                    else if (fs == "unverified") identity_.fidelity = FidelityLevel::V0;
                }
                if (auto* cs = j->find("capabilities"); cs && cs->is_array() && !cs->as_array().empty()) {
                    instance_caps_.clear();
                    for (const auto& c : cs->as_array()) {
                        if (c.is_string()) instance_caps_.push_back(c.as_string());
                    }
                }
            }
        }
    }

    /* NOTE: entry_ MUST stay declared BEFORE handle_ so handle_ is closed/destroyed while plugin DLL/SO is still mapped! */
    std::shared_ptr<ProviderRegistry::RegisteredEntry> entry_;
    PlProviderDescriptorV1 desc_{};
    PlTransportHandle handle_{nullptr};
    DeviceIdentity identity_;
    std::vector<std::string> instance_caps_;
};

void host_emit_diag(void* host_ctx, int32_t level, const char* source, const char* op,
                    int32_t pl_err, int64_t os_err, uint64_t req_id, const char* dev_id, const char* msg) {
    auto* diag = static_cast<DiagnosticsBus*>(host_ctx);
    if (!diag) return;
    diag->emit(static_cast<DiagLevel>(level),
               source ? source : "plugin",
               op ? op : "",
               msg ? msg : "",
               pl_err, os_err, req_id,
               dev_id ? dev_id : "");
}

int32_t host_validate_schema(void*, const char* schema_json, const char* inst_json, char* err_buf, size_t err_cap) {
    if (!schema_json || !inst_json) return PL_ERR_INVALID_ARG;
    auto s = parse_json(schema_json);
    if (!s) {
        if (err_buf && err_cap > 0) std::snprintf(err_buf, err_cap, "%s", s.error().message.c_str());
        return PL_ERR_SCHEMA_INVALID;
    }
    auto inst = parse_json(inst_json);
    if (!inst) {
        if (err_buf && err_cap > 0) std::snprintf(err_buf, err_cap, "%s", inst.error().message.c_str());
        return PL_ERR_SCHEMA_INVALID;
    }
    auto res = validate_json_schema(*s, *inst);
    if (!res.valid) {
        if (err_buf && err_cap > 0) std::snprintf(err_buf, err_cap, "%s", res.summary().c_str());
        return PL_ERR_SCHEMA_INVALID;
    }
    return PL_OK;
}

int64_t host_clock_now_ns(void*) {
    return std::chrono::duration_cast<std::chrono::nanoseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

FidelityLevel parse_fidelity_str(std::string_view s) noexcept {
    if (s == "V1") return FidelityLevel::V1;
    if (s == "V2") return FidelityLevel::V2;
    if (s == "V3") return FidelityLevel::V3;
    if (s == "V4") return FidelityLevel::V4;
    if (s == "V5") return FidelityLevel::V5;
    return FidelityLevel::V0;
}

} // namespace

JsonValue ProviderInfo::to_json() const {
    JsonValue obj = JsonValue::object();
    obj["provider_id"] = provider_id;
    obj["transport_kind"] = transport_kind;
    obj["display_name"] = display_name;
    obj["version"] = version;
    obj["dynamic_plugin"] = dynamic_plugin;
    obj["supported_fidelity_mask"] = static_cast<int64_t>(supported_fidelity_mask);
    JsonValue schemes = JsonValue::array();
    for (const auto& s : uri_schemes) schemes.push_back(s);
    obj["uri_schemes"] = std::move(schemes);
    JsonValue caps = JsonValue::array();
    for (const auto& c : capabilities) caps.push_back(c);
    obj["capabilities"] = std::move(caps);
    obj["config_schema"] = config_schema;
    return obj;
}

ProviderRegistry::ProviderRegistry(DiagnosticsBus& diag) : diag_(diag) {
    host_api_.struct_size = sizeof(PlHostApiV1);
    host_api_.abi_version = PL_EXTENSION_ABI_VERSION;
    host_api_.host_ctx = &diag_;
    host_api_.emit_diagnostic = &host_emit_diag;
    host_api_.validate_json_schema = &host_validate_schema;
    host_api_.clock_now_ns = &host_clock_now_ns;
}

ProviderRegistry::~ProviderRegistry() {
    std::vector<std::shared_ptr<RegisteredEntry>> old;
    {
        std::lock_guard lk(mu_);
        old.swap(entries_);
    }
    /* Destroy entries in reverse order; any live DevicePtr keeps its shared_ptr alive safely */
    while (!old.empty()) old.pop_back();
}

VoidResult ProviderRegistry::register_provider(const PlProviderDescriptorV1& desc,
                                               bool dynamic_plugin,
                                               std::string plugin_path) {
    return register_provider_internal(&desc, dynamic_plugin, std::move(plugin_path), nullptr);
}

VoidResult ProviderRegistry::register_provider_internal(const PlProviderDescriptorV1* desc_ptr,
                                                        bool dynamic_plugin,
                                                        std::string plugin_path,
                                                        void* native_module) {
    if (!desc_ptr) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "Null provider descriptor", "registry", "register"));
    }
    constexpr size_t kDescV1Size =
        offsetof(PlProviderDescriptorV1, management_vtable) + sizeof(PlProviderDescriptorV1::management_vtable);
    constexpr size_t kDescV2Size = sizeof(PlProviderDescriptorV1);
    const uint32_t abi_ver = desc_ptr->abi_version;
    const uint32_t struct_sz = desc_ptr->struct_size;
    if (abi_ver == PL_EXTENSION_ABI_VERSION_V1) {
        if (struct_sz != kDescV1Size) {
            return std::unexpected(Error::make(ErrorCode::VersionMismatch, "PlProviderDescriptorV1 (ABI v1) struct_size mismatch", "registry", "register"));
        }
    } else if (abi_ver == PL_EXTENSION_ABI_VERSION_V2) {
        if (struct_sz != kDescV2Size) {
            return std::unexpected(Error::make(ErrorCode::VersionMismatch, "PlProviderDescriptorV1 (ABI v2) struct_size mismatch", "registry", "register"));
        }
    } else {
        return std::unexpected(Error::make(ErrorCode::VersionMismatch,
            "Unsupported provider extension ABI version " + std::to_string(abi_ver) + " (supported: 1, 2)",
            "registry", "register"));
    }
    /* Copy strictly struct_sz bytes so ABI v1 callers passing a v0.1.2-sized struct are never read past EOF. */
    PlProviderDescriptorV1 desc{};
    std::memcpy(&desc, desc_ptr, struct_sz);
    if (desc.usb_vtable_v2 && desc.usb_vtable_v2->struct_size != sizeof(PlUsbEndpointVTableV2)) {
        return std::unexpected(Error::make(ErrorCode::VersionMismatch, "PlUsbEndpointVTableV2 struct_size mismatch", "registry", "register"));
    }
    if (!desc.provider_id || !desc.transport_kind || !desc.create_instance || !desc.destroy_instance || !desc.device_vtable) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "Incomplete provider descriptor", "registry", "register"));
    }

    JsonValue schema = JsonValue::object();
    if (desc.config_schema_json && desc.config_schema_json[0] != '\0') {
        auto parsed = parse_json(desc.config_schema_json);
        if (!parsed || !parsed->is_object()) {
            return std::unexpected(Error::make(ErrorCode::SchemaInvalid, "Provider config_schema_json is invalid JSON object", "registry", "register"));
        }
        schema = std::move(*parsed);
    }

    auto entry = std::make_shared<RegisteredEntry>();
    entry->desc = desc;
    entry->native_module = native_module;
    entry->info.provider_id = desc.provider_id;
    entry->info.transport_kind = desc.transport_kind;
    entry->info.display_name = desc.display_name ? desc.display_name : desc.transport_kind;
    entry->info.version = desc.version ? desc.version : "0.4.0";
    entry->info.config_schema = std::move(schema);
    entry->info.supported_fidelity_mask = desc.supported_fidelity_mask;
    entry->info.dynamic_plugin = dynamic_plugin;
    entry->info.plugin_path = std::move(plugin_path);

    if (desc.uri_schemes) {
        for (size_t i = 0; desc.uri_schemes[i] != nullptr; ++i) {
            entry->info.uri_schemes.emplace_back(desc.uri_schemes[i]);
        }
    }
    if (desc.capabilities) {
        for (size_t i = 0; desc.capabilities[i] != nullptr; ++i) {
            entry->info.capabilities.emplace_back(desc.capabilities[i]);
        }
    }

    {
        std::lock_guard lk(mu_);
        for (const auto& existing : entries_) {
            if (existing->info.provider_id == entry->info.provider_id) {
                /* Avoid double-closing native_module in ~RegisteredEntry if caller cleans up on error */
                entry->native_module = nullptr;
                entry->desc.shutdown = nullptr;
                return std::unexpected(Error::make(ErrorCode::InvalidArg, "Duplicate provider_id: " + entry->info.provider_id, "registry", "register"));
            }
        }
        entries_.push_back(entry);
    }
    diag_.emit(DiagLevel::Info, "registry", "register_provider",
               "Registered transport provider " + entry->info.provider_id + " (kind=" + entry->info.transport_kind + ")");
    return {};
}

VoidResult ProviderRegistry::load_plugin(std::string_view shared_library_path) {
    if (shared_library_path.empty() || contains_control_chars(shared_library_path)) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "Invalid plugin path", "registry", "load_plugin"));
    }
    std::string path(shared_library_path);
    void* mod = nullptr;
    PlProviderV1InitFn init_fn = nullptr;

#if defined(_WIN32)
    int64_t os_err = 0;
    HMODULE hm = LoadLibraryA(path.c_str());
    if (!hm) {
        os_err = static_cast<int64_t>(GetLastError());
        return std::unexpected(Error::make(ErrorCode::NotFound, "LoadLibrary failed for plugin: " + path, "registry", "load_plugin", os_err));
    }
    mod = static_cast<void*>(hm);
    init_fn = reinterpret_cast<PlProviderV1InitFn>(GetProcAddress(hm, PL_PLUGIN_ENTRY_SYMBOL));
    if (!init_fn) {
        os_err = static_cast<int64_t>(GetLastError());
        FreeLibrary(hm);
        return std::unexpected(Error::make(ErrorCode::VersionMismatch, "Missing symbol " PL_PLUGIN_ENTRY_SYMBOL, "registry", "load_plugin", os_err));
    }
#else
    mod = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!mod) {
        const char* dlerr = dlerror();
        return std::unexpected(Error::make(ErrorCode::NotFound, std::string("dlopen failed: ") + (dlerr ? dlerr : "unknown"), "registry", "load_plugin"));
    }
    init_fn = reinterpret_cast<PlProviderV1InitFn>(dlsym(mod, PL_PLUGIN_ENTRY_SYMBOL));
    if (!init_fn) {
        dlclose(mod);
        return std::unexpected(Error::make(ErrorCode::VersionMismatch, "Missing symbol " PL_PLUGIN_ENTRY_SYMBOL, "registry", "load_plugin"));
    }
#endif

    PlProviderDescriptorV1 desc{};
    int32_t rc = init_fn(&host_api_, &desc);
    if (rc == PL_ERR_VERSION_MISMATCH) {
        PlHostApiV1 host_v1 = host_api_;
        host_v1.abi_version = PL_EXTENSION_ABI_VERSION_V1;
        std::memset(&desc, 0, sizeof(desc));
        rc = init_fn(&host_v1, &desc);
    }
    if (rc != PL_OK) {
#if defined(_WIN32)
        FreeLibrary(static_cast<HMODULE>(mod));
#else
        dlclose(mod);
#endif
        return std::unexpected(Error::from_status(rc, "Plugin init failed", "registry", "load_plugin"));
    }

    auto reg = register_provider_internal(&desc, true, path, mod);
    if (!reg) {
        constexpr size_t kShutdownEnd = offsetof(PlProviderDescriptorV1, shutdown) + sizeof(desc.shutdown);
        if (desc.struct_size >= kShutdownEnd && desc.shutdown) desc.shutdown(desc.provider_ctx);
#if defined(_WIN32)
        FreeLibrary(static_cast<HMODULE>(mod));
#else
        dlclose(mod);
#endif
        return reg;
    }
    return {};
}

std::vector<ProviderInfo> ProviderRegistry::list_providers() const {
    std::lock_guard lk(mu_);
    std::vector<ProviderInfo> out;
    out.reserve(entries_.size());
    for (const auto& e : entries_) out.push_back(e->info);
    return out;
}

std::shared_ptr<ProviderRegistry::RegisteredEntry> ProviderRegistry::lookup_scheme_locked(std::string_view scheme) const {
    for (const auto& e : entries_) {
        for (const auto& s : e->info.uri_schemes) {
            if (s == scheme) return e;
        }
    }
    return nullptr;
}

std::shared_ptr<ProviderRegistry::RegisteredEntry> ProviderRegistry::lookup_kind_locked(std::string_view kind) const {
    for (const auto& e : entries_) {
        if (e->info.transport_kind == kind) return e;
    }
    return nullptr;
}

Result<ProviderInfo> ProviderRegistry::find_by_scheme(std::string_view scheme) const {
    std::lock_guard lk(mu_);
    auto e = lookup_scheme_locked(scheme);
    if (!e) return std::unexpected(Error::make(ErrorCode::NotFound, "No provider registered for URI scheme: " + std::string(scheme), "registry", "find_by_scheme"));
    return e->info;
}

Result<ProviderInfo> ProviderRegistry::find_by_kind(std::string_view kind) const {
    std::lock_guard lk(mu_);
    auto e = lookup_kind_locked(kind);
    if (!e) return std::unexpected(Error::make(ErrorCode::NotFound, "No provider registered for transport kind: " + std::string(kind), "registry", "find_by_kind"));
    return e->info;
}

Result<std::pair<std::string, JsonValue>> ProviderRegistry::parse_uri(std::string_view uri) const {
    /* Full normative URI envelope validation (<= 2048B, no spaces/C0/C1/Bidi/%00-%1F/%7F/..) */
    if (auto env = validate_uri_envelope(uri); !env) {
        return std::unexpected(env.error());
    }
    auto colon = uri.find(':');
    if (colon == std::string_view::npos || colon == 0) {
        return std::unexpected(Error::make(ErrorCode::InvalidArg, "URI missing scheme prefix", "registry", "parse_uri"));
    }
    std::string scheme(uri.substr(0, colon));
    std::transform(scheme.begin(), scheme.end(), scheme.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    /* Pass normalized lowercase scheme to provider so SIM-TCP: can never flip to real OS I/O */
    std::string normalized_uri = scheme + std::string(uri.substr(colon));

    std::shared_ptr<RegisteredEntry> entry;
    {
        std::lock_guard lk(mu_);
        entry = lookup_scheme_locked(scheme);
        if (!entry) {
            return std::unexpected(Error::make(ErrorCode::NotFound, "Unknown URI scheme: " + scheme, "registry", "parse_uri"));
        }
    }

    if (!entry->desc.parse_uri) {
        JsonValue cfg = JsonValue::object();
        cfg["uri"] = normalized_uri;
        return std::make_pair(entry->info.transport_kind, std::move(cfg));
    }

    std::string out_buf;
    int32_t rc = call_growing_str(8192, out_buf, [&](char* p, size_t* l) {
        return entry->desc.parse_uri(entry->desc.provider_ctx, normalized_uri.c_str(), p, l);
    });
    if (rc != PL_OK) {
        return std::unexpected(Error::from_status(rc, "Provider rejected URI: " + normalized_uri, entry->desc.provider_id, "parse_uri"));
    }
    auto cfg = parse_json(out_buf);
    if (!cfg) return std::unexpected(cfg.error());
    return std::make_pair(entry->info.transport_kind, std::move(*cfg));
}

Result<DevicePtr> ProviderRegistry::create_device(std::string_view transport_kind, const JsonValue& config) const {
    std::shared_ptr<RegisteredEntry> entry;
    {
        std::lock_guard lk(mu_);
        entry = lookup_kind_locked(transport_kind);
        if (!entry) {
            return std::unexpected(Error::make(ErrorCode::NotFound, "Unknown transport kind: " + std::string(transport_kind), "registry", "create_device"));
        }
    }

    const auto& desc = entry->desc;
    const auto& schema = entry->info.config_schema;
    if (schema.is_object() && !schema.as_object().empty()) {
        auto val = validate_json_schema(schema, config);
        if (!val.valid) {
            return std::unexpected(Error::make(ErrorCode::SchemaInvalid, "Config failed provider schema: " + val.summary(), desc.provider_id, "create_device"));
        }
    }

    std::string cfg_str = config.dump();
    if (desc.validate_config) {
        char err_buf[512] = {};
        int32_t vrc = desc.validate_config(desc.provider_ctx, cfg_str.c_str(), err_buf, sizeof(err_buf));
        if (vrc != PL_OK) {
            err_buf[sizeof(err_buf) - 1] = '\0';
            return std::unexpected(Error::from_status(vrc, err_buf[0] ? err_buf : "Provider config validation failed", desc.provider_id, "validate_config"));
        }
    }

    PlTransportHandle handle = nullptr;
    int32_t rc = desc.create_instance(desc.provider_ctx, cfg_str.c_str(), &handle);
    if (rc != PL_OK || !handle) {
        return std::unexpected(Error::from_status(rc != PL_OK ? rc : PL_ERR_INTERNAL,
            "Provider create_instance failed", desc.provider_id, "create_instance"));
    }

    DeviceIdentity id;
    id.transport_kind = desc.transport_kind;
    id.display_name = desc.display_name ? desc.display_name : desc.transport_kind;
    id.logical_device_id = std::string(desc.transport_kind) + ":" + std::to_string(reinterpret_cast<uintptr_t>(handle));
    if (auto* v = config.find("virtual"); v && v->is_bool()) id.is_virtual = v->as_bool();
    id.fidelity = id.is_virtual ? FidelityLevel::V1 : FidelityLevel::V0;
    if (auto* v = config.find("endpoint"); v && v->is_string()) id.display_name = v->as_string();
    if (auto* v = config.find("port"); v && v->is_string()) id.display_name = v->as_string();

    return std::make_unique<PluginDeviceAdapter>(std::move(entry), handle, std::move(id));
}

Result<DevicePtr> ProviderRegistry::create_from_uri(std::string_view uri) const {
    auto parsed = parse_uri(uri);
    if (!parsed) return std::unexpected(parsed.error());
    return create_device(parsed->first, parsed->second);
}

Result<std::vector<DeviceIdentity>> ProviderRegistry::discover_kind(std::string_view kind, const JsonValue& filter) const {
    std::shared_ptr<RegisteredEntry> entry;
    {
        std::lock_guard lk(mu_);
        entry = lookup_kind_locked(kind);
        if (!entry) return std::unexpected(Error::make(ErrorCode::NotFound, "Unknown transport kind: " + std::string(kind), "registry", "discover"));
    }
    const auto& desc = entry->desc;
    std::vector<DeviceIdentity> out;
    if (!desc.discover) return out;
    std::string fstr = filter.dump();
    std::string buf;
    int32_t rc = call_growing_str(65536, buf, [&](char* p, size_t* l) {
        return desc.discover(desc.provider_ctx, fstr.c_str(), p, l);
    });
    if (rc != PL_OK) return std::unexpected(Error::from_status(rc, "Provider discovery failed", desc.provider_id, "discover"));
    auto j = parse_json(buf);
    if (!j || !j->is_array()) return out;
    for (const auto& item : j->as_array()) {
        if (!item.is_object()) continue;
        DeviceIdentity id;
        if (auto* v = item.find("logical_device_id"); v && v->is_string()) id.logical_device_id = v->as_string();
        if (auto* v = item.find("topology_key"); v && v->is_string()) id.topology_key = v->as_string();
        if (auto* v = item.find("transport_kind"); v && v->is_string()) id.transport_kind = v->as_string();
        else id.transport_kind = desc.transport_kind;
        if (auto* v = item.find("display_name"); v && v->is_string()) id.display_name = v->as_string();
        if (auto* v = item.find("manufacturer"); v && v->is_string()) id.manufacturer = v->as_string();
        if (auto* v = item.find("model"); v && v->is_string()) id.model = v->as_string();
        if (auto* v = item.find("serial_number"); v && v->is_string()) id.serial_number = v->as_string();
        if (auto* v = item.find("usb_vid"); v && v->is_int()) id.usb_vid = static_cast<uint16_t>(v->as_int());
        if (auto* v = item.find("usb_pid"); v && v->is_int()) id.usb_pid = static_cast<uint16_t>(v->as_int());
        if (auto* v = item.find("ieee1284_id"); v && v->is_string()) id.ieee1284_id = v->as_string();
        if (auto* v = item.find("mac_address"); v && v->is_string()) id.mac_address = v->as_string();
        if (auto* v = item.find("bt_address"); v && v->is_string()) id.bt_address = v->as_string();
        if (auto* v = item.find("snmp_sys_object_id"); v && v->is_string()) id.snmp_sys_object_id = v->as_string();
        if (auto* v = item.find("is_virtual"); v && v->is_bool()) id.is_virtual = v->as_bool();
        if (auto* v = item.find("is_bluetooth_serial"); v && v->is_bool()) id.is_bluetooth_serial = v->as_bool();
        if (auto* v = item.find("is_non_peripheral_port"); v && v->is_bool()) id.is_non_peripheral_port = v->as_bool();
        if (auto* v = item.find("fidelity"); v && v->is_string()) id.fidelity = parse_fidelity_str(v->as_string());
        else id.fidelity = id.is_virtual ? FidelityLevel::V1 : FidelityLevel::V0;
        if (auto* bs = item.find("bindings"); bs && bs->is_array()) {
            for (const auto& b : bs->as_array()) {
                if (!b.is_object()) continue;
                DeviceBinding db;
                if (auto* v = b.find("scheme"); v && v->is_string()) db.scheme = v->as_string();
                if (auto* v = b.find("locator"); v && v->is_string()) db.locator = v->as_string();
                if (auto* v = b.find("driver_binding"); v && v->is_string()) db.driver_binding = v->as_string();
                if (auto* v = b.find("is_virtual"); v && v->is_bool()) db.is_virtual = v->as_bool();
                if (auto* v = b.find("fidelity"); v && v->is_string()) db.fidelity = parse_fidelity_str(v->as_string());
                else db.fidelity = id.fidelity;
                if (auto* v = b.find("priority"); v && v->is_int()) db.priority = static_cast<int>(v->as_int());
                if (auto* cs = b.find("capabilities"); cs && cs->is_array()) {
                    for (const auto& c : cs->as_array()) if (c.is_string()) db.capabilities.push_back(c.as_string());
                }
                id.bindings.push_back(std::move(db));
            }
        }
        out.push_back(std::move(id));
    }
    return deduplicate_devices(std::move(out));
}

Result<std::vector<DeviceIdentity>> ProviderRegistry::discover_all(const JsonValue& filter) const {
    std::vector<std::string> kinds;
    {
        std::lock_guard lk(mu_);
        for (const auto& e : entries_) kinds.push_back(e->info.transport_kind);
    }
    std::vector<DeviceIdentity> all;
    for (const auto& k : kinds) {
        if (auto r = discover_kind(k, filter); r) {
            for (auto& d : *r) all.push_back(std::move(d));
        }
    }
    return deduplicate_devices(std::move(all));
}

} // namespace pl
