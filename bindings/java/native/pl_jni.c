#include <jni.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "pl/c_api.h"

/*
 * PeripheralLink Java 8+ JNI Native Bridge (32-bit x86 & 64-bit x64).
 * Consumes ONLY the stable C ABI (pl/c_api.h) with zero C++ ABI exposure.
 * Includes strict NULL checks, array bounds checks, OOM checks,
 * and two-call dynamic buffer sizing (zero large stack frames).
 */

static void throw_java_exception(JNIEnv* env, const char* class_name, const char* msg) {
    jclass cls = (*env)->FindClass(env, class_name);
    if (cls) (*env)->ThrowNew(env, cls, msg ? msg : "");
}

static void throw_pl_exception(JNIEnv* env, int32_t code, const char* msg) {
    jclass cls = (*env)->FindClass(env, "io/github/mkduncan/peripherallink/PeripheralLinkException");
    if (!cls) return;
    jmethodID ctor = (*env)->GetMethodID(env, cls, "<init>", "(ILjava/lang/String;)V");
    if (!ctor) return;
    jstring jmsg = (*env)->NewStringUTF(env, msg ? msg : pl_status_name(code));
    jobject ex = (*env)->NewObject(env, cls, ctor, (jint)code, jmsg);
    if (ex) (*env)->Throw(env, (jthrowable)ex);
}

static int validate_byte_slice(JNIEnv* env, jbyteArray arr, jint off, jint len) {
    if (!arr) {
        throw_java_exception(env, "java/lang/NullPointerException", "byte[] buffer is null");
        return 0;
    }
    jsize arr_len = (*env)->GetArrayLength(env, arr);
    if (off < 0 || len < 0 || (int64_t)off + (int64_t)len > (int64_t)arr_len) {
        throw_java_exception(env, "java/lang/IndexOutOfBoundsException", "offset/length out of byte[] bounds");
        return 0;
    }
    return 1;
}

typedef int32_t (*PlStringQueryFn)(void* state, char* buf, size_t* inout_len);

static jstring call_c_string_query(JNIEnv* env, PlStringQueryFn fn, void* state, const char* err_msg) {
    size_t cap = 4096u;
    for (int attempt = 0; attempt < 2; ++attempt) {
        char* buf = (char*)malloc(cap);
        if (!buf) {
            throw_java_exception(env, "java/lang/OutOfMemoryError", "native allocation failed");
            return NULL;
        }
        size_t len = cap;
        int32_t rc = fn(state, buf, &len);
        if (rc == PL_OK) {
            jstring out = (*env)->NewStringUTF(env, buf);
            free(buf);
            return out;
        }
        free(buf);
        if (rc == PL_ERR_BUFFER_TOO_SMALL && attempt == 0 && len > cap && len <= (16u * 1024u * 1024u)) {
            cap = len;
            continue;
        }
        throw_pl_exception(env, rc, err_msg);
        return NULL;
    }
    throw_pl_exception(env, PL_ERR_BUFFER_TOO_SMALL, err_msg);
    return NULL;
}

JNIEXPORT jint JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_abiVersion(JNIEnv* env, jclass cls) {
    (void)env; (void)cls;
    return (jint)pl_abi_version();
}

JNIEXPORT jstring JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_sdkVersion(JNIEnv* env, jclass cls) {
    (void)cls;
    return (*env)->NewStringUTF(env, pl_sdk_version());
}

JNIEXPORT jlong JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_contextCreate(JNIEnv* env, jclass cls) {
    (void)cls;
    pl_context_t ctx = NULL;
    int32_t rc = pl_context_create(&ctx);
    if (rc != PL_OK) { throw_pl_exception(env, rc, "pl_context_create failed"); return 0; }
    return (jlong)(intptr_t)ctx;
}

JNIEXPORT void JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_contextDestroy(JNIEnv* env, jclass cls, jlong handle) {
    (void)env; (void)cls;
    pl_context_destroy((pl_context_t)(intptr_t)handle);
}

JNIEXPORT void JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_loadPlugin(JNIEnv* env, jclass cls, jlong ctx, jstring path) {
    (void)cls;
    if (!path) { throw_java_exception(env, "java/lang/NullPointerException", "plugin path is null"); return; }
    const char* p = (*env)->GetStringUTFChars(env, path, NULL);
    if (!p) return;
    int32_t rc = pl_load_plugin((pl_context_t)(intptr_t)ctx, p);
    (*env)->ReleaseStringUTFChars(env, path, p);
    if (rc != PL_OK) throw_pl_exception(env, rc, "pl_load_plugin failed");
}

static int32_t discover_cb(void* state, char* buf, size_t* len) {
    return pl_discover_json((pl_context_t)state, "{}", buf, len);
}

JNIEXPORT jstring JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_discoverJson(JNIEnv* env, jclass cls, jlong ctx) {
    (void)cls;
    return call_c_string_query(env, discover_cb, (void*)(intptr_t)ctx, "pl_discover_json failed");
}

JNIEXPORT jlong JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_connectUri(JNIEnv* env, jclass cls, jlong ctx, jstring uri, jint timeoutMs) {
    (void)cls;
    if (!uri) { throw_java_exception(env, "java/lang/NullPointerException", "uri is null"); return 0; }
    if (timeoutMs < 0) { throw_java_exception(env, "java/lang/IllegalArgumentException", "timeoutMs < 0"); return 0; }
    const char* u = (*env)->GetStringUTFChars(env, uri, NULL);
    if (!u) return 0;
    pl_device_t dev = NULL;
    int32_t rc = pl_connect_uri((pl_context_t)(intptr_t)ctx, u, (uint32_t)timeoutMs, &dev);
    (*env)->ReleaseStringUTFChars(env, uri, u);
    if (rc != PL_OK) { throw_pl_exception(env, rc, "pl_connect_uri failed"); return 0; }
    return (jlong)(intptr_t)dev;
}

JNIEXPORT void JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_deviceClose(JNIEnv* env, jclass cls, jlong dev) {
    (void)env; (void)cls;
    pl_device_close((pl_device_t)(intptr_t)dev);
}

JNIEXPORT jint JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_streamWrite(JNIEnv* env, jclass cls, jlong dev, jbyteArray data, jint off, jint len, jint timeoutMs) {
    (void)cls;
    if (!validate_byte_slice(env, data, off, len)) return -1;
    if (timeoutMs < 0) { throw_java_exception(env, "java/lang/IllegalArgumentException", "timeoutMs < 0"); return -1; }
    if (len == 0) return 0;
    jbyte* elems = (*env)->GetByteArrayElements(env, data, NULL);
    if (!elems) { throw_java_exception(env, "java/lang/OutOfMemoryError", "GetByteArrayElements failed"); return -1; }
    size_t written = 0;
    int32_t rc = pl_stream_write((pl_device_t)(intptr_t)dev, (const uint8_t*)(elems + off), (size_t)len, &written, (uint32_t)timeoutMs);
    (*env)->ReleaseByteArrayElements(env, data, elems, JNI_ABORT);
    if (rc != PL_OK) { throw_pl_exception(env, rc, "pl_stream_write failed"); return -1; }
    return (jint)written;
}

JNIEXPORT jint JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_streamRead(JNIEnv* env, jclass cls, jlong dev, jbyteArray buf, jint off, jint len, jint timeoutMs) {
    (void)cls;
    if (!validate_byte_slice(env, buf, off, len)) return -1;
    if (timeoutMs < 0) { throw_java_exception(env, "java/lang/IllegalArgumentException", "timeoutMs < 0"); return -1; }
    if (len == 0) return 0;
    uint8_t* tmp = (uint8_t*)malloc((size_t)len);
    if (!tmp) { throw_java_exception(env, "java/lang/OutOfMemoryError", "streamRead buffer allocation failed"); return -1; }
    size_t nread = 0;
    int32_t rc = pl_stream_read((pl_device_t)(intptr_t)dev, tmp, (size_t)len, &nread, (uint32_t)timeoutMs);
    if (rc == PL_OK && nread > 0 && nread <= (size_t)len) {
        (*env)->SetByteArrayRegion(env, buf, off, (jsize)nread, (const jbyte*)tmp);
    }
    free(tmp);
    if (rc == PL_ERR_TIMEOUT) { throw_pl_exception(env, rc, "pl_stream_read timed out"); return -1; }
    if (rc != PL_OK) { throw_pl_exception(env, rc, "pl_stream_read failed"); return -1; }
    return (jint)nread;
}

JNIEXPORT jlong JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_sessionCreate(JNIEnv* env, jclass cls, jlong ctx, jlong dev, jstring profileId) {
    (void)cls;
    const char* p = "";
    if (profileId) {
        p = (*env)->GetStringUTFChars(env, profileId, NULL);
        if (!p) return 0;
    }
    pl_session_t sess = NULL;
    int32_t rc = pl_session_create((pl_context_t)(intptr_t)ctx, (pl_device_t)(intptr_t)dev, p, &sess);
    if (profileId) (*env)->ReleaseStringUTFChars(env, profileId, p);
    if (rc != PL_OK) { throw_pl_exception(env, rc, "pl_session_create failed"); return 0; }
    return (jlong)(intptr_t)sess;
}

JNIEXPORT void JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_sessionDestroy(JNIEnv* env, jclass cls, jlong sess) {
    (void)env; (void)cls;
    pl_session_destroy((pl_session_t)(intptr_t)sess);
}

JNIEXPORT jstring JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_sessionCommand(JNIEnv* env, jclass cls, jlong sess, jstring cmd, jboolean idempotent, jint timeoutMs) {
    (void)cls;
    if (!cmd) { throw_java_exception(env, "java/lang/NullPointerException", "command is null"); return NULL; }
    if (timeoutMs < 0) { throw_java_exception(env, "java/lang/IllegalArgumentException", "timeoutMs < 0"); return NULL; }
    const char* c = (*env)->GetStringUTFChars(env, cmd, NULL);
    if (!c) return NULL;
    size_t cap = 16384u;
    char* reply = (char*)malloc(cap);
    if (!reply) {
        (*env)->ReleaseStringUTFChars(env, cmd, c);
        throw_java_exception(env, "java/lang/OutOfMemoryError", "reply allocation failed");
        return NULL;
    }
    size_t rlen = cap;
    int32_t rc = pl_session_command((pl_session_t)(intptr_t)sess, c, idempotent == JNI_TRUE, reply, &rlen, (uint32_t)timeoutMs);
    (*env)->ReleaseStringUTFChars(env, cmd, c);
    if (rc != PL_OK) {
        free(reply);
        throw_pl_exception(env, rc, "pl_session_command failed");
        return NULL;
    }
    jstring out = (*env)->NewStringUTF(env, reply);
    free(reply);
    return out;
}

struct BleStatusQuery { pl_device_t dev; uint32_t timeout_ms; };
static int32_t ble_status_cb(void* state, char* buf, size_t* len) {
    struct BleStatusQuery* q = (struct BleStatusQuery*)state;
    return pl_ble_prov_get_status_json(q->dev, buf, len, q->timeout_ms);
}

JNIEXPORT jstring JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_bleProvSetConfig(JNIEnv* env, jclass cls, jlong dev, jstring ssid, jstring pass, jint secType, jint timeoutMs) {
    (void)cls;
    if (!ssid) { throw_java_exception(env, "java/lang/NullPointerException", "ssid is null"); return NULL; }
    if (timeoutMs < 0) { throw_java_exception(env, "java/lang/IllegalArgumentException", "timeoutMs < 0"); return NULL; }
    const char* s = (*env)->GetStringUTFChars(env, ssid, NULL);
    if (!s) return NULL;
    const char* p = "";
    if (pass) {
        p = (*env)->GetStringUTFChars(env, pass, NULL);
        if (!p) { (*env)->ReleaseStringUTFChars(env, ssid, s); return NULL; }
    }
    int32_t rc = pl_ble_prov_set_config((pl_device_t)(intptr_t)dev, s, p, (uint32_t)secType, (uint32_t)timeoutMs);
    (*env)->ReleaseStringUTFChars(env, ssid, s);
    if (pass) (*env)->ReleaseStringUTFChars(env, pass, p);
    if (rc != PL_OK) { throw_pl_exception(env, rc, "pl_ble_prov_set_config failed"); return NULL; }
    struct BleStatusQuery q = {(pl_device_t)(intptr_t)dev, (uint32_t)timeoutMs};
    return call_c_string_query(env, ble_status_cb, &q, "pl_ble_prov_get_status_json failed");
}

struct DiagPollQuery { pl_context_t ctx; size_t max_events; };
static int32_t diag_poll_cb(void* state, char* buf, size_t* len) {
    struct DiagPollQuery* q = (struct DiagPollQuery*)state;
    return pl_diag_poll_json(q->ctx, q->max_events, buf, len);
}

JNIEXPORT jstring JNICALL Java_io_github_mkduncan_peripherallink_NativeBridge_pollDiagnosticsJson(JNIEnv* env, jclass cls, jlong ctx, jint maxEvents) {
    (void)cls;
    if (maxEvents <= 0) { throw_java_exception(env, "java/lang/IllegalArgumentException", "maxEvents must be > 0"); return NULL; }
    struct DiagPollQuery q = {(pl_context_t)(intptr_t)ctx, (size_t)maxEvents};
    return call_c_string_query(env, diag_poll_cb, &q, "pl_diag_poll_json failed");
}
