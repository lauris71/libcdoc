// SPDX-FileCopyrightText: Estonian Information System Authority
// SPDX-License-Identifier: LGPL-2.1-or-later

%module(directors="1") CDoc

%{
#include "CDoc.h"
#include "Io.h"
#include "Configuration.h"
#include "CDocWriter.h"
#include "CDocReader.h"
#include "Logger.h"
#include "Lock.h"
#include "NetworkBackend.h"
#include "PKCS11Backend.h"
#include "Recipient.h"
#include "Utils.h"
#include "Wrapper.h"
#include <iostream>
%}

// Handle standard C++ types
%include "std_string.i"
%include "std_vector.i"

%include "typemaps.i"

%ignore libcdoc::MultiDataSource;
%ignore libcdoc::MultiDataConsumer;
%ignore libcdoc::IStreamSource;
%ignore libcdoc::OStreamConsumer;
%ignore libcdoc::VectorConsumer;
%ignore libcdoc::VectorSource;
%ignore libcdoc::FileListConsumer;
%ignore libcdoc::FileListSource;

// Ignore until there is straightfoward string_view translation
%ignore libcdoc::CDoc2;

%ignore libcdoc::CDocWriter::createWriter(int version, DataConsumer *dst, bool take_ownership, Configuration *conf, CryptoBackend *crypto, NetworkBackend *network);
%ignore libcdoc::CDocWriter::createWriter(int version, std::ostream& ofs, Configuration *conf, CryptoBackend *crypto, NetworkBackend *network);
%ignore libcdoc::CDocWriter::encrypt(MultiDataSource& src, const std::vector<libcdoc::Recipient>& recipients);

%ignore libcdoc::CDocReader::getFMK(std::vector<uint8_t>& fmk, const libcdoc::Lock& lock);
%ignore libcdoc::CDocReader::nextFile(std::string& name, int64_t& size);
%ignore libcdoc::CDocReader::getLockForCert(Lock& lock, const std::vector<uint8_t>& cert);
%ignore libcdoc::CDocReader::decrypt(const std::vector<uint8_t>& fmk, MultiDataConsumer *consumer);
%ignore libcdoc::CDocReader::createReader(std::istream& ifs, Configuration *conf, CryptoBackend *crypto, NetworkBackend *network);

%ignore libcdoc::Configuration::KEYSERVER_SEND_URL;
%ignore libcdoc::Configuration::KEYSERVER_FETCH_URL;
%ignore libcdoc::Configuration::AUTH_SERVER;
%ignore libcdoc::Configuration::RP_SERVER;
%ignore libcdoc::Configuration::SHARE_SERVER_URLS;
%ignore libcdoc::Configuration::SHARE_SIGNER;
%ignore libcdoc::Configuration::SHARE_SIGNER_SID;
%ignore libcdoc::Configuration::SHARE_SIGNER_MID;
%ignore libcdoc::Configuration::PHONE_NUMBER;
%ignore libcdoc::Configuration::DISPLAY_TEXT;
%ignore libcdoc::Configuration::CDOC1_MAX_DECOMPRESSED_SIZE;
%ignore libcdoc::Configuration::CDOC2_MAX_DECOMPRESSED_SIZE;
%ignore libcdoc::Configuration::ALLOW_PATHNAMES;
%ignore libcdoc::Configuration::FILENAME_MODE;

%ignore libcdoc::PKCS11Backend::Handle;
%ignore libcdoc::PKCS11Backend::findCertificates(const std::string& label);
%ignore libcdoc::PKCS11Backend::findSecretKeys(const std::string& label);
%ignore libcdoc::PKCS11Backend::findCertificates(const std::vector<uint8_t>& public_key);
%ignore libcdoc::PKCS11Backend::getCertificate(std::vector<uint8_t>& val, bool& rsa, int slot, const std::vector<uint8_t>& pin, const std::vector<uint8_t>& id, const std::string& label);
%ignore libcdoc::PKCS11Backend::getPublicKey(std::vector<uint8_t>& val, bool& rsa, int slot, const std::vector<uint8_t>& pin, const std::vector<uint8_t>& id, const std::string& label);

// Java: map the output parameter 'val' of getCertificate/getPublicKey to
// DataBuffer (the std::vector<uint8_t>& dst typemap below) so that the data
// written by C++ is actually visible on the Java side. The default byte[]
// mapping is input-only and silently discards the result.
#ifdef SWIGJAVA
%typemap(jtype) std::vector<uint8_t>& val "DataBuffer"
%typemap(jstype) std::vector<uint8_t>& val "DataBuffer"
%typemap(jni) std::vector<uint8_t>& val "jobject"
%typemap(in) std::vector<uint8_t>& val %{
    // DataBuffer in (val)
    jclass $1_class = jenv->FindClass("ee/ria/cdoc/DataBuffer");
    jmethodID $1_mid = jenv->GetStaticMethodID($1_class, "getCPtr", "(Lee/ria/cdoc/DataBuffer;)J");
    jlong $1_cptr = jenv->CallStaticLongMethod($1_class, $1_mid, $input);
    libcdoc::DataBuffer *$1_db = (libcdoc::DataBuffer *) $1_cptr;
    $1 = $1_db->data;
%}
%typemap(javain) std::vector<uint8_t>& val "$javainput"
%typemap(javaout) std::vector<uint8_t>& val "$jnicall"
%typemap(freearg) std::vector<uint8_t>& val %{
    // DataBuffer freearg (val)
%}
#endif

// Map C++ integer types for all language bindings
%apply long long { libcdoc::result_t }
%apply long long { int64_t }
%apply long long { uint64_t }
%apply int { uint16_t }
%apply int { int32_t }
%apply int { unsigned int }

//
// CDocWriter
//

%extend libcdoc::CDocWriter {
    int64_t writeData(const uint8_t *src, size_t pos, size_t size) {
        return $self->writeData(src + pos, size);
    }
};

//
// CDocReader
//

// Custom wrapper to do away with const qualifiers
%extend libcdoc::CDocReader {
    std::vector<libcdoc::Lock> getLocks() {
        const std::vector<libcdoc::Lock> &locks = $self->getLocks();
        std::vector<libcdoc::Lock> p(locks.cbegin(), locks.cend());
        return std::move(p);
    }
    std::vector<uint8_t> getFMK(unsigned int lock_idx) {
        std::vector<uint8_t> fmk;
        $self->getFMK(fmk, lock_idx);
        return fmk;
    }
};
%ignore libcdoc::CDocReader::getLocks();

//
// DataBuffer
//

%ignore libcdoc::DataBuffer::data;
%ignore libcdoc::DataBuffer::DataBuffer(std::vector<uint8_t> *_data);
%ignore libcdoc::DataBuffer::reset();

//
// DataConsumer
//

%ignore libcdoc::DataConsumer::write(const std::vector<uint8_t>& src);

//
// CertificateList
//

%ignore libcdoc::CertificateList::data;
%ignore libcdoc::CertificateList::CertificateList(std::vector<std::vector<uint8_t>> *_data);
%ignore libcdoc::CertificateList::reset();
%ignore libcdoc::CertificateList::setData(const std::vector<std::vector<uint8_t>>& _data);
%ignore libcdoc::CertificateList::getData();

//
// Recipient
//

%ignore libcdoc::Recipient::rcpt_key;
%ignore libcdoc::Recipient::cert;
// getLabel(std::map<std::string_view, std::string_view>) requires the
// Java typemaps from std_map_string_view.i; other languages keep it ignored
#ifndef SWIGJAVA
%ignore libcdoc::Recipient::getLabel;
#endif
%extend libcdoc::Recipient {
    std::vector<uint8_t> getRcptKey() {
        return $self->rcpt_key;
    }
    void setRcptKey(const std::vector<uint8_t>& key) {
        $self->rcpt_key = key;
    }
    std::vector<uint8_t> getCert() {
        return $self->cert;
    }
    void setCert(const std::vector<uint8_t>& value) {
        $self->cert = value;
    }
};

//
// Lock
//

%ignore libcdoc::Lock::Lock;
%ignore libcdoc::Lock::type;
%ignore libcdoc::Lock::pk_type;
%ignore libcdoc::Lock::label;
%ignore libcdoc::Lock::encrypted_fmk;
%ignore libcdoc::Lock::setBytes;
%ignore libcdoc::Lock::setString;
%ignore libcdoc::Lock::setInt;
%extend libcdoc::Lock {
    Type getType() {
        return $self->type;
    }
    Algorithm getAlgorithm() {
        return $self->pk_type;
    }
    Curve getCurve() {
        return $self->ec_type;
    }
    std::string getLabel() {
        return $self->label;
    }
    std::vector<uint8_t> getEncryptedFMK() {
        return $self->encrypted_fmk;
    }
}

//
// Configuration
//

%ignore libcdoc::JSONConfiguration::JSONConfiguration(std::istream& ifs);
%ignore libcdoc::JSONConfiguration::parse(std::istream& ifs);

//
// NetworkBackend
//

%ignore libcdoc::NetworkBackend::ShareInfo::share;
%extend libcdoc::NetworkBackend::ShareInfo {
    std::vector<uint8_t> getShare() {
        return $self->share;
    }
    void setShare(const std::vector<uint8_t>& share) {
        $self->share = share;
    }
};

// The params map is exposed through accessors so that language-specific
// map typemaps (Java: java.util.Map<String,String>) apply. Wrapping the
// member directly would produce an unusable opaque-pointer proxy.
%ignore libcdoc::NetworkBackend::SessionData::params;
%extend libcdoc::NetworkBackend::SessionData {
    std::map<std::string, std::string> getParams() const {
        return $self->params;
    }
    void setParams(const std::map<std::string, std::string>& params) {
        $self->params = params;
    }
};

// Enable director support for classes with virtual methods
%feature("director") libcdoc::DataSource;
%feature("director") libcdoc::CryptoBackend;
%feature("director") libcdoc::PKCS11Backend;
%feature("director") libcdoc::NetworkBackend;
%feature("director") libcdoc::Configuration;
%feature("director") libcdoc::Logger;

#ifdef SWIGPYTHON
%include <exception.i>
%include <stdint.i>

// Director typemaps for result_t return values from Python
%typemap(directorout) libcdoc::result_t {
    $result = (libcdoc::result_t)PyLong_AsLongLong($input);
}
%typemap(directorin) libcdoc::result_t {
    $input = PyLong_FromLongLong($1);
}

// Typemap: (const uint8_t *src, size_t size) <- bytes/bytearray (used by writeData)
%typemap(in) (const uint8_t *src, size_t size) {
    if (PyBytes_Check($input)) {
        $1 = (uint8_t *)PyBytes_AsString($input);
        $2 = PyBytes_Size($input);
    } else if (PyByteArray_Check($input)) {
        $1 = (uint8_t *)PyByteArray_AsString($input);
        $2 = PyByteArray_Size($input);
    } else {
        SWIG_exception(SWIG_TypeError, "Expected bytes or bytearray");
    }
}
%typemap(typecheck, precedence=SWIG_TYPECHECK_STRING) (const uint8_t *src, size_t size) {
    $1 = PyBytes_Check($input) || PyByteArray_Check($input);
}

// Typemap: (uint8_t *dst, size_t size) <- bytearray (used by readData)
%typemap(in) (uint8_t *dst, size_t size) {
    if (PyByteArray_Check($input)) {
        $1 = (uint8_t *)PyByteArray_AsString($input);
        $2 = PyByteArray_Size($input);
    } else {
        SWIG_exception(SWIG_TypeError, "Expected bytearray");
    }
}
%typemap(typecheck, precedence=SWIG_TYPECHECK_STRING) (uint8_t *dst, size_t size) {
    $1 = PyByteArray_Check($input);
}

// Typemap: std::vector<uint8_t> <-> Python bytes
%typemap(in) std::vector<uint8_t> {
    if (PyBytes_Check($input)) {
        const char* data = PyBytes_AsString($input);
        Py_ssize_t size = PyBytes_Size($input);
        $1 = std::vector<uint8_t>(data, data + size);
    } else if (PyByteArray_Check($input)) {
        const char* data = PyByteArray_AsString($input);
        Py_ssize_t size = PyByteArray_Size($input);
        $1 = std::vector<uint8_t>(data, data + size);
    } else {
        SWIG_exception(SWIG_TypeError, "Expected bytes or bytearray");
    }
}
%typemap(out) std::vector<uint8_t> {
    $result = PyBytes_FromStringAndSize(
        reinterpret_cast<const char*>($1.data()), $1.size());
}

// Output parameter: std::vector<uint8_t>& -> second return value
%typemap(in, numinputs=0) std::vector<uint8_t>& (std::vector<uint8_t> temp) {
    $1 = &temp;
}
%typemap(argout) std::vector<uint8_t>& {
    PyObject* bytes = PyBytes_FromStringAndSize(
        reinterpret_cast<const char*>($1->data()), $1->size());
    $result = SWIG_Python_AppendOutput($result, bytes, 0);
}

// Exception handling: C++ exceptions -> Python RuntimeError
%exception {
    try {
        $action
    } catch (const std::exception& e) {
        SWIG_exception(SWIG_RuntimeError, e.what());
    }
}

// Template instantiations for Python
%template(ByteVector) std::vector<uint8_t>;
%template(ByteVectorVector) std::vector<std::vector<uint8_t>>;
%template(StringVector) std::vector<std::string>;
#endif

#ifdef SWIGJAVA
%include "arrays_java.i"
%include "std_string_utf8.i"
%include "std_string_view.i"
%include "std_map.i"
%include "std_map_string_view.i"
%include "enums.swg"
%javaconst(1);

// CDoc.setLogger: keep a Java reference to the Logger. The C++ side stores
// the raw pointer in a static global without ownership, and the SWIG director
// only holds a weak reference to the Java proxy - so without this reference
// the GC could collect the Logger while the library still calls into it.
%rename("setLoggerInternal") libcdoc::setLogger;
%pragma(java) modulecode=%{
    // Java reference pinning the Logger installed via setLogger
    private static Logger currentLogger;

    public static void setLogger(Logger logger) {
        currentLogger = logger;
        setLoggerInternal(logger);
    }
%}

%typemap(javaout, throws="CDocException") libcdoc::result_t %{
{
    long result = $jnicall;
    if (result < 0) throw new CDocException((int) result, this.getLastErrorStr((int) result));
    return result;
}
%}

%typemap(javadirectorout, throws="CDocException") libcdoc::result_t "$javacall"

//
// const uint8_t *src <- byte[]
//

%typemap(in, throws="CDocException") (const uint8_t *src) %{
    $1 = (uint8_t *) jenv->GetByteArrayElements($input, NULL);
%}
%typemap(javain) const uint8_t *src "$javainput"
%typemap(jni) const uint8_t *src "jbyteArray"
%typemap(jtype) const uint8_t *src "byte[]"
%typemap(jstype) const uint8_t *src "byte[]"

//
// const uint8_t *src, size_t len <- byte[]
//

%typemap(in, throws="CDocException") (const uint8_t *src, size_t size) %{
    $1 = (uint8_t *) jenv->GetByteArrayElements($input, NULL);
    $2 = jenv->GetArrayLength($input);
%}
%typemap(javain) (const uint8_t *src, size_t size) "$javainput"
%typemap(jni) (const uint8_t *src, size_t size) "jbyteArray"
%typemap(jtype) (const uint8_t *src, size_t size) "byte[]"
%typemap(jstype) (const uint8_t *src, size_t size) "byte[]"

//
// uint8_t *dst, size_t size <- byte[]
//

%typemap(in, throws="CDocException") (uint8_t *dst, size_t size) %{
    $1 = (uint8_t *) jenv->GetByteArrayElements($input, NULL);
    $2 = jenv->GetArrayLength($input);
%}
%typemap(freearg) (uint8_t *dst, size_t size) %{
    jenv->ReleaseByteArrayElements($input, (jbyte *) $1, 0);
%}
%typemap(javain) (uint8_t *dst, size_t size) "$javainput"
%typemap(jni) (uint8_t *dst, size_t size) "jbyteArray"
%typemap(jtype) (uint8_t *dst, size_t size) "byte[]"
%typemap(jstype) (uint8_t *dst, size_t size) "byte[]"
%typemap(directorin,descriptor="[B") (uint8_t *dst, size_t size) %{
    // (uint8_t *dst, size_t size) directorin

    // Use scope guard to read back after Java call
    auto del = [&] (jbyteArray *ba) {
        // std::cerr << "deleting Byte array\n";
        uint8_t *data = (uint8_t *) jenv->GetByteArrayElements(*ba, NULL);
        memcpy($1, data, $2);
        jenv->ReleaseByteArrayElements(*ba, (jbyte *) data, 0);
    };
    std::unique_ptr<jbyteArray, decltype(del)> $1_ba(new jbyteArray, del);
    *$1_ba = jenv->NewByteArray($2);
    $input = *$1_ba;
%}
%typemap(javadirectorin) (uint8_t *dst, size_t size) "$jniinput"

//
// std::vector<uint8_t> <-> byte[]
//

%fragment("SWIG_VectorUnsignedCharToJavaArray", "header") {
static jbyteArray SWIG_VectorUnsignedCharToJavaArray(JNIEnv *jenv, const std::vector<unsigned char> &data) {
    jbyteArray jresult = jenv->NewByteArray(data.size());
    if(jresult)
        jenv->SetByteArrayRegion(jresult, 0, data.size(), (const jbyte*)data.data());
    return jresult;
}}
%fragment("SWIG_JavaArrayToVectorUnsignedChar", "header") {
static std::vector<unsigned char> SWIG_JavaArrayToVectorUnsignedChar(JNIEnv *jenv, jbyteArray data) {
    std::vector<unsigned char> result(jenv->GetArrayLength(data));
    jenv->GetByteArrayRegion(data, 0, result.size(), (jbyte*)result.data());
    return result;
}}
%typemap(out, fragment="SWIG_VectorUnsignedCharToJavaArray") std::vector<uint8_t>
%{ jresult = SWIG_VectorUnsignedCharToJavaArray(jenv, result); // std::vector<uint8_t> out %}
%typemap(out, fragment="SWIG_VectorUnsignedCharToJavaArray") std::vector<uint8_t>&
%{ jresult = SWIG_VectorUnsignedCharToJavaArray(jenv, *result); // std::vector<uint8_t>& out %}
%typemap(in, fragment="SWIG_JavaArrayToVectorUnsignedChar") std::vector<uint8_t>
%{ $1 = SWIG_JavaArrayToVectorUnsignedChar(jenv, $input); // std::vector<uint8_t> in %}
%typemap(in) std::vector<uint8_t>& %{
    std::vector<uint8_t> $1_vec = SWIG_JavaArrayToVectorUnsignedChar(jenv, $input); //  std::vector<uint8_t>& in
    $1 = &$1_vec;
%}
%typemap(jtype) std::vector<uint8_t>, std::vector<uint8_t>& "byte[]"
%typemap(jstype) std::vector<uint8_t>, std::vector<uint8_t>& "byte[]"
%typemap(jni) std::vector<uint8_t>, std::vector<uint8_t>& "jbyteArray"
%typemap(javaout) std::vector<uint8_t>, std::vector<uint8_t>& {
    return $jnicall;
}
%typemap(freearg) std::vector<uint8_t>, std::vector<uint8_t>&
%{ // std::vector<uint8_t>, std::vector<uint8_t>& freearg %}
%typemap(javain) std::vector<uint8_t>, std::vector<uint8_t>& "$javainput"
%typemap(directorin,descriptor="[B") std::vector<uint8_t>, std::vector<uint8_t>& %{
    $input = jenv->NewByteArray($1.size());
    jenv->SetByteArrayRegion($input, 0, $1.size(), (const jbyte*)$1.data());
%}
%typemap(javadirectorin) std::vector<uint8_t>, std::vector<uint8_t>& "$jniinput"
%apply std::vector<uint8_t>& { const std::vector<uint8_t>& }

//
// std::vector<uint8_t>& dst <-> DataBuffer
//

%typemap(out) std::vector<uint8_t>& dst %{
    // DataBuffer out
%}
%typemap(freearg) std::vector<uint8_t>& dst %{
    // DataBuffer freearg
%}
%typemap(in) std::vector<uint8_t>& dst %{
    // DataBuffer in
    jclass $1_class = jenv->FindClass("ee/ria/cdoc/DataBuffer");
    jmethodID $1_mid = jenv->GetStaticMethodID($1_class, "getCPtr", "(Lee/ria/cdoc/DataBuffer;)J");
    jlong $1_cptr = jenv->CallStaticLongMethod($1_class, $1_mid, $input);
    libcdoc::DataBuffer *$1_db = (libcdoc::DataBuffer *) $1_cptr;
    $1 = $1_db->data;
%}
%typemap(jtype) std::vector<uint8_t>& dst "DataBuffer"
%typemap(jstype) std::vector<uint8_t>& dst "DataBuffer"
%typemap(jni) std::vector<uint8_t>& dst "jobject"
%typemap(javaout) std::vector<uint8_t>& dst "$jnicall"
%typemap(javain) std::vector<uint8_t>& dst "$javainput"
%typemap(directorin,descriptor="Lee/ria/cdoc/DataBuffer;") std::vector<uint8_t>& dst %{
    // DataBuffer directorin

    // Use scope guard to reset DataBuffer after Java call
    auto del = [&] (libcdoc::DataBuffer *db) {
        // std::cerr << "deleting DataBuffer\n";
        db->reset();
    };
    std::unique_ptr<libcdoc::DataBuffer, decltype(del)> $1_db(new libcdoc::DataBuffer(&$1), del);

    jclass buf_class = jenv->FindClass("ee/ria/cdoc/DataBuffer");
    jmethodID mid = jenv->GetMethodID(buf_class, "<init>", "(JZ)V");
    jobject obj = jenv->NewObject(buf_class, mid, (jlong) $1_db.get(), JNI_FALSE);
    $input = obj;
%}
%typemap(directorout) std::vector<uint8_t>& dst %{
    // DataBuffer directorout
%}
%typemap(javadirectorin) std::vector<uint8_t>& dst "$jniinput"
%typemap(javadirectorout) std::vector<uint8_t>& dst %{
    // DataBuffer javadirectorout
    $javacall
%}

//
// std::vector<std::string>& <- String[]
//

%typemap(in) std::vector<std::string>& %{
    // std::vector<std::string>& in
    jsize $input_size = jenv->GetArrayLength($input);
    std::vector<std::string> $1_vec;
    for (jsize i = 0; i < $input_size; i++) {
        jstring jstr = (jstring) jenv->GetObjectArrayElement($input, i);
        const char *chars = jenv->GetStringUTFChars(jstr, nullptr);
        $1_vec.push_back(chars);
        jenv->ReleaseStringUTFChars(jstr, chars);
    }
    $1 = &$1_vec;
%}
%typemap(jtype) std::vector<std::string>& "String[]"
%typemap(jstype) std::vector<std::string>& "String[]"
%typemap(jni) std::vector<std::string>& "jobjectArray"
%typemap(javain) std::vector<std::string>& "$javainput"

//
// std::map<std::string, std::string>& (method arguments) <-> java.util.Map<String,String>
//
// fetchShare/signSID/signMID take the signature parameters as a string map.
// The in-direction converts a Java Map to a temporary C++ map (read-only,
// the convention for these parameters). The directorin-direction converts
// C++ -> Java for upcalls into Java NetworkBackend implementations.
//

%fragment("SWIG_JavaMapToStringMap", "header") {
static std::map<std::string, std::string> SWIG_JavaMapToStringMap(JNIEnv *jenv, jobject jmap) {
    std::map<std::string, std::string> result;
    if (!jmap)
        return result;
    jclass map_class = jenv->FindClass("java/util/Map");
    jmethodID entry_set_mid = jenv->GetMethodID(map_class, "entrySet", "()Ljava/util/Set;");
    jobject entry_set = jenv->CallObjectMethod(jmap, entry_set_mid);
    jclass set_class = jenv->FindClass("java/util/Set");
    jmethodID iterator_mid = jenv->GetMethodID(set_class, "iterator", "()Ljava/util/Iterator;");
    jobject iterator = jenv->CallObjectMethod(entry_set, iterator_mid);
    jclass iterator_class = jenv->FindClass("java/util/Iterator");
    jmethodID has_next_mid = jenv->GetMethodID(iterator_class, "hasNext", "()Z");
    jmethodID next_mid = jenv->GetMethodID(iterator_class, "next", "()Ljava/lang/Object;");
    jclass entry_class = jenv->FindClass("java/util/Map$Entry");
    jmethodID get_key_mid = jenv->GetMethodID(entry_class, "getKey", "()Ljava/lang/Object;");
    jmethodID get_value_mid = jenv->GetMethodID(entry_class, "getValue", "()Ljava/lang/Object;");
    while (jenv->CallBooleanMethod(iterator, has_next_mid)) {
        jobject entry = jenv->CallObjectMethod(iterator, next_mid);
        jstring jkey = (jstring) jenv->CallObjectMethod(entry, get_key_mid);
        jstring jval = (jstring) jenv->CallObjectMethod(entry, get_value_mid);
        result.emplace(SWIG_JavaJstringToUtf8(jenv, jkey), SWIG_JavaJstringToUtf8(jenv, jval));
        jenv->DeleteLocalRef(entry);
        jenv->DeleteLocalRef(jkey);
        jenv->DeleteLocalRef(jval);
    }
    jenv->DeleteLocalRef(entry_set);
    jenv->DeleteLocalRef(iterator);
    return result;
}}

%fragment("SWIG_StringMapToJavaMap", "header") {
static jobject SWIG_StringMapToJavaMap(JNIEnv *jenv, const std::map<std::string, std::string> &data) {
    jclass map_class = jenv->FindClass("java/util/HashMap");
    jmethodID mid_new = jenv->GetMethodID(map_class, "<init>", "()V");
    jmethodID mid_put = jenv->GetMethodID(map_class, "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;");
    jobject jmap = jenv->NewObject(map_class, mid_new);
    for (const auto &pair : data) {
        jstring key = SWIG_JavaUtf8ToJstring(jenv, pair.first);
        jstring val = SWIG_JavaUtf8ToJstring(jenv, pair.second);
        jenv->CallObjectMethod(jmap, mid_put, key, val);
        jenv->DeleteLocalRef(key);
        jenv->DeleteLocalRef(val);
    }
    return jmap;
}}

// in: Java Map -> temporary C++ map (input-only parameters)
%typemap(in, fragment="SWIG_JavaMapToStringMap") std::map<std::string, std::string>&,
                                                  const std::map<std::string, std::string>& %{
    std::map<std::string, std::string> $1_map = SWIG_JavaMapToStringMap(jenv, $input);
    $1 = &$1_map;
%}
%typemap(jni) std::map<std::string, std::string>&, const std::map<std::string, std::string>& "jobject"
%typemap(jtype) std::map<std::string, std::string>&, const std::map<std::string, std::string>& "java.util.Map<String,String>"
%typemap(jstype) std::map<std::string, std::string>&, const std::map<std::string, std::string>& "java.util.Map<String,String>"
%typemap(javain) std::map<std::string, std::string>&, const std::map<std::string, std::string>& "$javainput"

// directorin: C++ map -> Java Map (upcall into a Java NetworkBackend)
%typemap(directorin, descriptor="Ljava/util/Map;", fragment="SWIG_StringMapToJavaMap")
        std::map<std::string, std::string>&, const std::map<std::string, std::string>& %{
    $input = SWIG_StringMapToJavaMap(jenv, $1);
%}
%typemap(javadirectorin) std::map<std::string, std::string>&, const std::map<std::string, std::string>& "$jniinput"

//
// std::vector<std::vector<uint8_t>> <- CertificateList
//

%typemap(in) std::vector<std::vector<uint8_t>>& %{
    // CertificateList in
    std::cerr << "%typemap(in) std::vector<std::vector<uint8_t>>&" << std::endl;
    jclass $1_class = jenv->FindClass("ee/ria/cdoc/CertificateList");
    jmethodID $1_mid = jenv->GetStaticMethodID($1_class, "getCPtr", "(Lee/ria/cdoc/CertificateList;)J");
    jlong $1_cptr = jenv->CallStaticLongMethod($1_class, $1_mid, $input);
    libcdoc::CertificateList *$1_db = (libcdoc::CertificateList *) $1_cptr;
    $1 = $1_db->data;
%}
%typemap(freearg) std::vector<std::vector<uint8_t>>& %{
    // std::vector<std::vector<uint8_t>>& freearg
%}
%typemap(jtype) std::vector<std::vector<uint8_t>>& "CertificateList"
%typemap(jstype) std::vector<std::vector<uint8_t>>& "CertificateList"
%typemap(jni) std::vector<std::vector<uint8_t>>& "jobject"
%typemap(javain) std::vector<std::vector<uint8_t>>& "$javainput"

%typemap(directorin,descriptor="Lee/ria/cdoc/CertificateList;") std::vector<std::vector<uint8_t>>& %{
    // CertificateList directorin

    // Use scope guard to reset CertificateList after Java call
    auto del = [&] (libcdoc::CertificateList *db) {
        // std::cerr << "deleting CertificateList\n";
        db->reset();
    };
    std::unique_ptr<libcdoc::CertificateList, decltype(del)> $1_db(new libcdoc::CertificateList(&$1), del);

    jclass buf_class = jenv->FindClass("ee/ria/cdoc/CertificateList");
    jmethodID mid = jenv->GetMethodID(buf_class, "<init>", "(JZ)V");
    jobject obj = jenv->NewObject(buf_class, mid, (jlong) $1_db.get(), JNI_FALSE);
    $input = obj;
%}
%typemap(directorout) std::vector<std::vector<uint8_t>>& %{
    std::cerr << "%typemap(directorout) std::vector<std::vector<uint8_t>>&" << std::endl;
    // std::vector<std::vector<uint8_t>>& directorout
%}
%typemap(javadirectorin) std::vector<std::vector<uint8_t>>& "$jniinput"
%typemap(javadirectorout) std::vector<std::vector<uint8_t>>& %{
    // std::vector<std::vector<uint8_t>>& javadirectorout
    $javacall
%}

// std::string_view <-> String typemaps are in std_string_view.i
// (standard UTF-8 via byte[] transport, see std_string_utf8.i)

// CDocReader

%typemap(javacode) libcdoc::CDocReader %{
    // Keep Java references to prevent GC deleting these prematurely
    private Configuration config;
    private CryptoBackend crypto;
    private NetworkBackend network;
    private DataSource source;

    public void readFile(java.io.OutputStream ofs) throws CDocException, java.io.IOException {
        byte[] buf = new byte[1024];
        long result = readData(buf);
        while(result > 0) {
            ofs.write(buf, 0, (int) result);
            result = readData(buf);
        }
    }

    // Called by the createReader(DataSource,...) overload to pin the source
    void setSource(DataSource src) {
        source = src;
    }
%}

%typemap(javaout) libcdoc::CDocReader * libcdoc::CDocReader::createReader {
    long cPtr = $jnicall;
    if (cPtr == 0) return null;
    CDocReader rdr = new CDocReader(cPtr, true);
    // Set Java references
    rdr.config = conf;
    rdr.crypto = crypto;
    rdr.network = network;
    return rdr;
}

// The DataSource overload of createReader is re-exposed under a distinct
// name so that its javaout typemap can also pin the source reference (C++
// takes ownership via take_ownership, so the Java proxy must not be GC'd
// while the reader is alive). SWIG javaout typemaps cannot be specialized
// by parameter types, so a separate %extend function is used.
%ignore libcdoc::CDocReader::createReader(libcdoc::DataSource *src, bool take_ownership, libcdoc::Configuration *conf, libcdoc::CryptoBackend *crypto, libcdoc::NetworkBackend *network);
%extend libcdoc::CDocReader {
    static libcdoc::CDocReader *createReaderFromSource(libcdoc::DataSource *src, bool take_ownership, libcdoc::Configuration *conf, libcdoc::CryptoBackend *crypto, libcdoc::NetworkBackend *network) {
        return libcdoc::CDocReader::createReader(src, take_ownership, conf, crypto, network);
    }
}

%typemap(javaout) libcdoc::CDocReader * libcdoc::CDocReader::createReaderFromSource {
    long cPtr = $jnicall;
    if (cPtr == 0) return null;
    CDocReader rdr = new CDocReader(cPtr, true);
    // Set Java references
    rdr.config = conf;
    rdr.crypto = crypto;
    rdr.network = network;
    rdr.source = src;
    return rdr;
}

// CDocWriter

%typemap(javacode) libcdoc::CDocWriter %{
    // Keep Java references to prevent GC deleting these prematurely
    private Configuration config;
    private CryptoBackend crypto;
    private NetworkBackend network;
%}

%typemap(javaout) libcdoc::CDocWriter * libcdoc::CDocWriter::createWriter {
    long cPtr = $jnicall;
    if (cPtr == 0) return null;
    CDocWriter wrtr = new CDocWriter(cPtr, true);
    // Set Java references
    wrtr.config = conf;
    wrtr.crypto = crypto;
    wrtr.network = network;
    return wrtr;
}

%typemap(javacode) libcdoc::Configuration %{
    public static final String KEYSERVER_SEND_URL = "KEYSERVER_SEND_URL";
    public static final String KEYSERVER_FETCH_URL = "KEYSERVER_FETCH_URL";
    public static final String AUTH_SERVER = "AUTH_SERVER";
    public static final String RP_SERVER = "RP_SERVER";
    public static final String SHARE_SERVER_URLS = "SHARE_SERVER_URLS";
    public static final String SHARE_SIGNER = "SHARE_SIGNER";
    public static final String SHARE_SIGNER_SID = "SMART_ID";
    public static final String SHARE_SIGNER_MID = "MOBILE_ID";
    public static final String PHONE_NUMBER = "PHONE_NUMBER";
    public static final String DISPLAY_TEXT = "DISPLAY_TEXT";
    public static final String CDOC1_MAX_DECOMPRESSED_SIZE = "CDOC1_MAX_DECOMPRESSED_SIZE";
    public static final String CDOC2_MAX_DECOMPRESSED_SIZE = "CDOC2_MAX_DECOMPRESSED_SIZE";
    public static final String ALLOW_PATHNAMES = "ALLOW_PATHNAMES";
    public static final String FILENAME_MODE = "FILENAME_MODE";
%}

%typemap(javaimports) ArrayList<byte[]> %{
    import java.util.ArrayList;
%}

%typemap(javaimports) std::vector<std::vector<uint8_t>>& %{
    import java.util.ArrayList;
%}
%typemap(javaimports) libcdoc::NetworkBackend %{
    import java.util.ArrayList;
    import java.util.Map;
%}
#endif

// Swig does not like visibility/declspec attributes
#define CDOC_EXPORT
#define CDOC_DISABLE_MOVE(X)

%include "CDoc.h"
%include "Wrapper.h"
%include "Io.h"
%include "Recipient.h"
%include "Lock.h"
%include "Configuration.h"
%include "CryptoBackend.h"
#ifdef SWIGJAVA
// The auto-generated wrapper for the static checkProxyCredentials would
// use `this.getLastErrorStr()`, which does not compile in a static
// context. Disable it and add the method by hand instead: it reports with
// the class's static getErrorStr(), while the instance methods keep the
// richer this.getLastErrorStr() reporting from the generic typemap.
%ignore libcdoc::NetworkBackend::checkProxyCredentials;

%typemap(javacode) libcdoc::NetworkBackend %{
  public static long checkProxyCredentials(ProxyCredentials credentials) throws CDocException {
    long result = CDoc.checkProxyCredentialsRaw(credentials);
    if (result < 0) throw new CDocException((int) result, getErrorStr(result));
    return result;
  }
%}
#endif
%include "NetworkBackend.h"
#ifdef SWIGJAVA
// Java-side bridge for the hand-written checkProxyCredentials above. It
// returns the raw error code as int64_t so the generic result_t javaout
// typemap (which references `this`) is not applied to it.
%inline %{
int64_t checkProxyCredentialsRaw(const libcdoc::NetworkBackend::ProxyCredentials& cred) {
    return libcdoc::NetworkBackend::checkProxyCredentials(cred);
}
%}
#endif
%include "PKCS11Backend.h"
%include "Logger.h"

// Entry-name helper exposed to bindings: CDocTool.java prepares names for
// addFile() with this (the writer accepts only clean names). Declared here
// because Utils.h is deliberately not wrapped as a whole.
namespace libcdoc {
    std::string repairFilename(std::string_view name);
}

// LockVector template must come after Lock.h is included so that
// SWIG knows about the libcdoc::Lock class definition.
%template(LockVector) std::vector<libcdoc::Lock>;

#ifdef SWIGJAVA
%typemap(javaout, throws="CDocException") libcdoc::result_t %{
{
    long result = $jnicall;
    if (result < 0) throw new CDocException((int) result, this.getLastErrorStr());
    return result;
}
%}
#endif

%include "CDocReader.h"
%include "CDocWriter.h"
