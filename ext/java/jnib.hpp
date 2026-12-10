#pragma once
#include "jni.h"
#include "protocol.hpp"
#include "pqxdh.hpp"

/*
    Contains the wrapper definitions for integrating gcrypt with java/kotlin.
*/

#define GCRYPT_JAVA Java_

#ifndef GCRYPT_PACKAGE_NAME
    #define GCRYPT_PACKAGE_NAME com_example_name_gcrypt_
#endif
// Package path prefix required by FindClass (using slashes)
#ifndef GCRYPT_PKG_PATH
    #define GCRYPT_PKG_PATH "com/example/name/gcrypt"
#endif


#define GCRYPT_JNI_FUNC_SIG(ret, cpp_structure_equivalent) extern "C" JNIEXPORT ret JNICALL

#define GCRYPT_LIB_JNI_FUNC(_name) GCRYPT_JAVA ## GCRYPT_PACKAGE_NAME ## _name

#define JNI_ENV_NAME env
#define JNI_INSTANCE_NAME instance

#define JNI_ENTRY_PCONTEXT JNIEnv* JNI_ENV_NAME, jobject JNI_INSTANCE_NAME
#define JNI_PCONTEXT JNIEnv* JNI_ENV_NAME
#define JNI_CONTEXT JNI_ENV_NAME
#define JNI_SESSION_NAME _GlobalSession

#define JNI_SESSION gcrypt::jni::JNI_SESSION_NAME

// Jni Object parameter
#define JNI_POBJ(x) "L" x ";"
// used to denote a conversion from obj->jobject visually.
#define JNI_OBJREF(obj) jobject


#pragma region JNI_InbuildMappings
    #define JNI_CONSTRUCTOR_NAME "<init>"
    #define JAVA_LANG_PACKAGE    "java/lang/"

    #define JAVA_OBJECT_NAME     "Object"
    #define JAVA_OBJECT_PATH     JAVA_LANG_PACKAGE JAVA_OBJECT_NAME
    #define JAVA_MAP_PATH        JAVA_LANG_PACKAGE "Map"
#pragma endregion

#pragma region JNI_StructureMappings
    #define JNI_INBUILT_hashmap_CLASSNAME_MAPPING           JAVA_LANG_PACKAGE "HashMap"
    #define JNI_local_key_bundle_CLASSNAME_MAPPING          GCRYPT_PKG_PATH "GcryptLocalKeyBundle"
    #define JNI_key_pair_CLASSNAME_MAPPING                  GCRYPT_PKG_PATH "GcryptKeyPair"
    #define JNI_id_key_CLASSNAME_MAPPING                    GCRYPT_PKG_PATH "GcryptIdKey"
    #define JNI_sid_key_CLASSNAME_MAPPING                   GCRYPT_PKG_PATH "GcryptSidKey"
    #define JNI_public_server_payload_CLASSNAME_MAPPING     GCRYPT_PKG_PATH "GcryptPublicServerPayload"
    #define JNI_refill_payload_CLASSNAME_MAPPING            GCRYPT_PKG_PATH "GcryptKeyRefillPayload"
    #define JNI_foreign_prekey_bundle_CLASSNAME_MAPPING     GCRYPT_PKG_PATH "GcryptForeignPreKeyBundle"
    #define JNI_session_init_result_CLASSNAME_MAPPING       GCRYPT_PKG_PATH "GcryptSessionInitResult"
    #define JNI_initial_message_handshake_CLASSNAME_MAPPING GCRYPT_PKG_PATH "GcryptInitialMessageHandshake"
    #define JNI_messaging_session_CLASSNAME_MAPPING         GCRYPT_PKG_PATH "GcryptMessagingSession"
#pragma endregion

#pragma region JNI_ObjectMethodSignatures
    #define JNI_INBUILD_hashmap_put_METHOD_SIG "(" JNI_POBJ(JAVA_OBJECT_PATH) JNI_POBJ(JAVA_OBJECT_PATH) ")" JNI_POBJ(JAVA_OBJECT_PATH)
#pragma endregion

#pragma region JNI_ObjectConstructorSignatures
    #define JNI_EMPTY_CONSTRUCTOR_SIG                 "()V"
    #define JNI_local_key_bundle_CONSTRUCTOR_SIG      "()V"
    #define JNI_key_pair_CONSTRUCTOR_SIG              "([B[B)V"
    #define JNI_id_key_CONSTRUCTOR_SIG                "([BI)V"
    #define JNI_sid_key_CONSTRUCTOR_SIG               "([BI[B)V"
    #define JNI_public_server_payload_CONSTRUCTOR_SIG "()V"
    #define JNI_refill_payload_CONSTRUCTOR_SIG        "()V"
    #define JNI_foreign_prekey_bundle_CONSTRUCTOR_SIG "()V"
#pragma endregion

namespace gcrypt::jni
{
    /// @brief All important keys, used for endpoints to avoid passing in keys each time.
    struct jni_session
    {
        xckeypair  IdentityKey;
        xcikeypair SignedPreKey;

    public:
        jni_session(gcrypt::pqxdh::local_key_bundle& ref)
        {
            IdentityKey = ref.IdentityKey;
            SignedPreKey = ref.SignedPreKey;
        }
    };

    /// @brief A Global reference to important key storage
    inline std::unique_ptr<jni_session> JNI_SESSION_NAME = nullptr;
}

/// @brief JNI Object Mapping
namespace gcrypt::jniOM::from
{
    template<std::size_t _Bytes>
    jbyteArray key(JNI_PCONTEXT, const gcrypt::key<_Bytes>& k)
    {
        jbyteArray array = env->NewByteArray(_Bytes);
        env->SetByteArrayRegion(array, 0, _Bytes, reinterpret_cast<const jbyte*>(k.data()));
        return array;
    }

    template<std::size_t _BytesPublic,
             std::size_t _BytesPrivate,
             template<std::size_t> typename _PublicKeyType = gcrypt::key,
             template<std::size_t> typename _PrivateKeyType = _PublicKeyType
            >
    jobject key_pair(JNI_PCONTEXT, const gcrypt::_keypair_impl<_PublicKeyType, _PrivateKeyType, _BytesPublic, _BytesPrivate>& k)
    {
        const jclass clazz = env->FindClass(JNI_key_pair_CLASSNAME_MAPPING);
        if (!clazz) return nullptr;

        jmethodID constructor = env->GetMethodID(clazz, JNI_CONSTRUCTOR_NAME, JNI_key_pair_CONSTRUCTOR_SIG);

        jbyteArray pubArray = key(JNI_CONTEXT, k.Public);
        jbyteArray privArray = key(JNI_CONTEXT, k.Private);

        jobject keyPairObj = env->NewObject(clazz, constructor, pubArray, privArray);

        env->DeleteLocalRef(pubArray);
        env->DeleteLocalRef(privArray);
        env->DeleteLocalRef(clazz);

        return keyPairObj;
    }

    template<std::size_t _Bytes>
    jobject id_key(JNI_PCONTEXT, const gcrypt::idkey<_Bytes>& k)
    {
        const jclass clazz = env->FindClass(JNI_id_key_CLASSNAME_MAPPING);
        if (!clazz) return nullptr;

        jmethodID constructor = env->GetMethodID(clazz, JNI_CONSTRUCTOR_NAME, JNI_id_key_CONSTRUCTOR_SIG);

        jbyteArray keyArray = key(JNI_CONTEXT, k.data);
        jint id = static_cast<jint>(k.identifier);

        jobject idKeyObj = env->NewObject(clazz, constructor, keyArray, id);

        env->DeleteLocalRef(keyArray);
        env->DeleteLocalRef(clazz);

        return idKeyObj;
    }

    template<std::size_t _Bytes, std::size_t _SigBytes>
    jobject sid_key(JNI_PCONTEXT, const gcrypt::sidkey<_Bytes, _SigBytes>& k)
    {
        const jclass clazz = env->FindClass(JNI_sid_key_CLASSNAME_MAPPING);
        if (!clazz) return nullptr;

        jmethodID constructor = env->GetMethodID(clazz, JNI_CONSTRUCTOR_NAME, JNI_sid_key_CONSTRUCTOR_SIG);

        jbyteArray keyArray = key(JNI_CONTEXT, k.data);
        jint id = static_cast<jint>(k.identifier);
        jbyteArray sigArray = key(JNI_CONTEXT, k.signature);

        jobject sidKeyObj = env->NewObject(clazz, constructor, keyArray, id, sigArray);

        env->DeleteLocalRef(keyArray);
        env->DeleteLocalRef(sigArray);
        env->DeleteLocalRef(clazz);

        return sidKeyObj;
    }

    template<std::size_t _BytesPublic, 
             std::size_t _BytesPrivate,
             template<std::size_t> class _PublicKeyType = gcrypt::key,
             template<std::size_t> class _PrivateKeyType = _PublicKeyType>
    jobject key_pair_map(JNI_PCONTEXT, const std::unordered_map<uint32_t, gcrypt::_keypair_impl<_PublicKeyType, _PrivateKeyType, _BytesPublic, _BytesPrivate>>& _map)
    {
        jclass hashMapClass = env->FindClass(JNI_INBUILT_hashmap_CLASSNAME_MAPPING);
        if (!hashMapClass) return nullptr;

        jmethodID constructor = env->GetMethodID(hashMapClass, JNI_CONSTRUCTOR_NAME, JNI_EMPTY_CONSTRUCTOR_SIG);
        jobject hashmap       = env->NewObject(hashMapClass, constructor);

        jmethodID putMethod   = env->GetMethodID(hashMapClass, "put", JNI_INBUILD_hashmap_put_METHOD_SIG);

        jclass integerClass = env->FindClass("java/lang/Integer");
        jmethodID intValueOf = env->GetStaticMethodID(integerClass, "valueOf", "(I)Ljava/lang/Integer;");

        for (const auto& [k, val] : _map)
        {
            jobject ckeyObj = env->CallStaticObjectMethod(integerClass, intValueOf, static_cast<jint>(k));
            jobject cval = key_pair(JNI_CONTEXT, val);

            env->CallObjectMethod(hashmap, putMethod, ckeyObj, cval);

            env->DeleteLocalRef(ckeyObj);
            env->DeleteLocalRef(cval);
        }
        
        env->DeleteLocalRef(integerClass);
        env->DeleteLocalRef(hashMapClass);
        return hashmap;
    }

    // =========================================================================
    // 2. Container (Vector / Array) Mappers
    // =========================================================================

    /// @brief Converts any container (std::vector or std::array) of idkey into a Java GcryptIdKey[] array.
    template<typename Container>
    jobjectArray id_key_vector(JNI_PCONTEXT, const Container& vec)
    {
        jclass elemClazz = env->FindClass(JNI_id_key_CLASSNAME_MAPPING);
        if (!elemClazz) return nullptr;

        jobjectArray array = env->NewObjectArray(vec.size(), elemClazz, nullptr);

        for (size_t i = 0; i < vec.size(); ++i) {
            jobject elem = id_key(JNI_CONTEXT, vec[i]);
            env->SetObjectArrayElement(array, i, elem);
            env->DeleteLocalRef(elem);
        }

        env->DeleteLocalRef(elemClazz);
        return array;
    }

    /// @brief Converts any container (std::vector or std::array) of sidkey into a Java GcryptSidKey[] array.
    template<typename Container>
    jobjectArray sid_key_vector(JNI_PCONTEXT, const Container& vec)
    {
        jclass elemClazz = env->FindClass(JNI_sid_key_CLASSNAME_MAPPING);
        if (!elemClazz) return nullptr;

        jobjectArray array = env->NewObjectArray(vec.size(), elemClazz, nullptr);

        for (size_t i = 0; i < vec.size(); ++i) {
            jobject elem = sid_key(JNI_CONTEXT, vec[i]);
            env->SetObjectArrayElement(array, i, elem);
            env->DeleteLocalRef(elem);
        }

        env->DeleteLocalRef(elemClazz);
        return array;
    }

    template<template<std::size_t> typename _KeyType = gcrypt::key, std::size_t _Bytes>
    jobjectArray key_vector(JNI_PCONTEXT, const std::vector<_KeyType<_Bytes>>& vec)
    {
        jclass elemClazz = env->FindClass("[B");
        if (!elemClazz) return nullptr;

        jobjectArray array = env->NewObjectArray(vec.size(), elemClazz, nullptr);

        for (size_t i = 0; i < vec.size(); ++i) {
            jobject elem = key(JNI_CONTEXT, vec[i]);
            env->SetObjectArrayElement(array, i, elem);
            env->DeleteLocalRef(elem);
        }

        env->DeleteLocalRef(elemClazz);
        return array;
    }

    template<std::size_t _BytesPublic, std::size_t _BytesPrivate>
    jobjectArray key_pair_vector(JNI_PCONTEXT, const std::vector<gcrypt::ukeypair<_BytesPublic, _BytesPrivate>>& vec)
    {
        jclass elemClazz = env->FindClass(JNI_key_pair_CLASSNAME_MAPPING);
        if (!elemClazz) return nullptr;

        jobjectArray array = env->NewObjectArray(vec.size(), elemClazz, nullptr);

        for (size_t i = 0; i < vec.size(); ++i) {
            jobject elem = key_pair(JNI_CONTEXT, vec[i]);
            env->SetObjectArrayElement(array, i, elem);
            env->DeleteLocalRef(elem);
        }

        env->DeleteLocalRef(elemClazz);
        return array;
    }

    // =========================================================================
    // Structure Mappers Java <- CPP
    // =========================================================================

    jobject local_key_bundle(JNI_PCONTEXT, const gcrypt::pqxdh::local_key_bundle& bundle)
    {
        const jclass clazz = env->FindClass(JNI_local_key_bundle_CLASSNAME_MAPPING);
        if (!clazz) return nullptr;

        jmethodID constructor = env->GetMethodID(clazz, JNI_CONSTRUCTOR_NAME, JNI_local_key_bundle_CONSTRUCTOR_SIG);
        jobject obj = env->NewObject(clazz, constructor);
        if (!obj) {
            env->DeleteLocalRef(clazz);
            return nullptr;
        }
        jfieldID fid_identityKey    = env->GetFieldID(clazz, "identityKey", "L" JNI_key_pair_CLASSNAME_MAPPING ";");
        jfieldID fid_signedPreKey   = env->GetFieldID(clazz, "signedPreKey", "L" JNI_key_pair_CLASSNAME_MAPPING ";");
        jfieldID fid_quantumPreKey  = env->GetFieldID(clazz, "quantumPreKey", "L" JNI_key_pair_CLASSNAME_MAPPING ";");
        jfieldID fid_oneTimePreKeys = env->GetFieldID(clazz, "oneTimePreKeys", "L" JAVA_MAP_PATH ";");
        jfieldID fid_oneTimeQuantum = env->GetFieldID(clazz, "oneTimeQuantumKeys", "L" JAVA_MAP_PATH ";");

        jobject identityObj = key_pair(JNI_CONTEXT, bundle.IdentityKey);
        env->SetObjectField(obj, fid_identityKey, identityObj);
        env->DeleteLocalRef(identityObj);

        jobject signedObj = key_pair(JNI_CONTEXT, bundle.SignedPreKey);
        env->SetObjectField(obj, fid_signedPreKey, signedObj);
        env->DeleteLocalRef(signedObj);

        jobject quantumObj = key_pair(JNI_CONTEXT, bundle.QuantumPreKey);
        env->SetObjectField(obj, fid_quantumPreKey, quantumObj);
        env->DeleteLocalRef(quantumObj);

        jobject otPreKeysMap = key_pair_map(JNI_CONTEXT, bundle.OneTimePreKeys);
        env->SetObjectField(obj, fid_oneTimePreKeys, otPreKeysMap);
        env->DeleteLocalRef(otPreKeysMap);

        jobject otQuantumMap = key_pair_map(JNI_CONTEXT, bundle.OneTimeQuantumKeys);
        env->SetObjectField(obj, fid_oneTimeQuantum, otQuantumMap);
        env->DeleteLocalRef(otQuantumMap);

        env->DeleteLocalRef(clazz);
        return obj;
    }
    jobject refill_payload(JNI_PCONTEXT, const gcrypt::pqxdh::refill_payload& payload)
    {
        const jclass clazz = env->FindClass(JNI_refill_payload_CLASSNAME_MAPPING);
        if (!clazz) return nullptr;

        jmethodID constructor = env->GetMethodID(clazz, JNI_CONSTRUCTOR_NAME, JNI_refill_payload_CONSTRUCTOR_SIG);
        if (!constructor) {
            env->DeleteLocalRef(clazz);
            return nullptr;
        }

        jobject obj = env->NewObject(clazz, constructor);
        if (!obj) {
            env->DeleteLocalRef(clazz);
            return nullptr;
        }

        jfieldID fid_oneTimePreKeys = env->GetFieldID(
            clazz, 
            "oneTimePreKeys", 
            "[L" JNI_id_key_CLASSNAME_MAPPING ";"
        );

        jfieldID fid_signedOneTimeQuantumPreKeys = env->GetFieldID(
            clazz, 
            "signedOneTimeQuantumPreKeys", 
            "[L" JNI_sid_key_CLASSNAME_MAPPING ";"
        );

        // Uses id_key_vector and sid_key_vector for std::vector
        jobject otPreKeysArray = id_key_vector(JNI_CONTEXT, payload.oneTimePreKeys);
        env->SetObjectField(obj, fid_oneTimePreKeys, otPreKeysArray);
        env->DeleteLocalRef(otPreKeysArray);

        jobject otQuantumArray = sid_key_vector(JNI_CONTEXT, payload.signedOneTimeQuantumPreKeys);
        env->SetObjectField(obj, fid_signedOneTimeQuantumPreKeys, otQuantumArray);
        env->DeleteLocalRef(otQuantumArray);

        env->DeleteLocalRef(clazz);
        return obj;
    }

    jobject public_server_payload(JNI_PCONTEXT, const gcrypt::pqxdh::public_server_payload& payload)
    {
        const jclass clazz = env->FindClass(JNI_public_server_payload_CLASSNAME_MAPPING);
        if (!clazz) return nullptr;

        jmethodID constructor = env->GetMethodID(clazz, JNI_CONSTRUCTOR_NAME, JNI_public_server_payload_CONSTRUCTOR_SIG);
        if (!constructor) {
            env->DeleteLocalRef(clazz);
            return nullptr;
        }

        jobject obj = env->NewObject(clazz, constructor);
        if (!obj) {
            env->DeleteLocalRef(clazz);
            return nullptr;
        }

        jfieldID fid_registration  = env->GetFieldID(clazz, "registration", "I");
        jfieldID fid_deviceId      = env->GetFieldID(clazz, "deviceId", "I");
        jfieldID fid_identityKey   = env->GetFieldID(clazz, "identityKey", "[B");
        jfieldID fid_signedPreKey  = env->GetFieldID(clazz, "signedPreKey", "L" JNI_sid_key_CLASSNAME_MAPPING ";");
        jfieldID fid_quantumPreKey = env->GetFieldID(clazz, "quantumPreKey", "L" JNI_sid_key_CLASSNAME_MAPPING ";");
        
        jfieldID fid_oneTimePreKeys = env->GetFieldID(
            clazz, 
            "oneTimePreKeys", 
            "[L" JNI_id_key_CLASSNAME_MAPPING ";"
        );
        jfieldID fid_signedOneTimeQuantumPreKeys = env->GetFieldID(
            clazz, 
            "signedOneTimeQuantumPreKeys", 
            "[L" JNI_sid_key_CLASSNAME_MAPPING ";"
        );

        env->SetIntField(obj, fid_registration, static_cast<jint>(payload.registration));
        env->SetIntField(obj, fid_deviceId, static_cast<jint>(payload.deviceId));

        jbyteArray identityKeyObj = key(JNI_CONTEXT, payload.identityKey);
        env->SetObjectField(obj, fid_identityKey, identityKeyObj);
        env->DeleteLocalRef(identityKeyObj);

        jobject signedPreKeyObj = sid_key(JNI_CONTEXT, payload.signedPreKey);
        env->SetObjectField(obj, fid_signedPreKey, signedPreKeyObj);
        env->DeleteLocalRef(signedPreKeyObj);

        jobject quantumPreKeyObj = sid_key(JNI_CONTEXT, payload.quantumPreKey);
        env->SetObjectField(obj, fid_quantumPreKey, quantumPreKeyObj);
        env->DeleteLocalRef(quantumPreKeyObj);

        // Uses id_key_vector and sid_key_vector for std::array
        jobject otPreKeysArray = id_key_vector(JNI_CONTEXT, payload.oneTimePreKeys);
        env->SetObjectField(obj, fid_oneTimePreKeys, otPreKeysArray);
        env->DeleteLocalRef(otPreKeysArray);

        jobject otQuantumArray = sid_key_vector(JNI_CONTEXT, payload.signedOneTimeQuantumPreKeys);
        env->SetObjectField(obj, fid_signedOneTimeQuantumPreKeys, otQuantumArray);
        env->DeleteLocalRef(otQuantumArray);

        env->DeleteLocalRef(clazz);
        return obj;
    }

    
}

namespace gcrypt::jniOM::to
{
    // =========================================================================
    // Structure Mappers Java -> CPP
    // =========================================================================
    template<std::size_t _Bytes>
    std::optional<gcrypt::key<_Bytes>> to_key(JNI_PCONTEXT, jbyteArray array)
    {
        if (!array || env->GetArrayLength(array) != static_cast<jsize>(_Bytes)) {
            return std::nullopt;
        }
        gcrypt::key<_Bytes> k;
        env->GetByteArrayRegion(array, 0, static_cast<jsize>(_Bytes), reinterpret_cast<jbyte*>(k.data()));
        return k;
    }

    template<std::size_t _Bytes>
    std::optional<gcrypt::idkey<_Bytes>> to_id_key(JNI_PCONTEXT, jobject obj)
    {
        if (!obj) return std::nullopt;

        jclass clazz = env->GetObjectClass(obj);
        jfieldID fid_key = env->GetFieldID(clazz, "key", "[B");
        jfieldID fid_id  = env->GetFieldID(clazz, "identifier", "I");

        jbyteArray jkey = static_cast<jbyteArray>(env->GetObjectField(obj, fid_key));
        jint id = env->GetIntField(obj, fid_id);

        auto kOpt = to_key<_Bytes>(JNI_CONTEXT, jkey);

        if (jkey) env->DeleteLocalRef(jkey);
        env->DeleteLocalRef(clazz);

        if (!kOpt) return std::nullopt;

        gcrypt::idkey<_Bytes> ret;
        ret.data = *kOpt;
        ret.identifier = static_cast<uint32_t>(id);
        return ret;
    }

    template<std::size_t _Bytes, std::size_t _SigBytes>
    std::optional<gcrypt::sidkey<_Bytes, _SigBytes>> to_sid_key(JNI_PCONTEXT, jobject obj)
    {
        if (!obj) return std::nullopt;

        jclass clazz = env->GetObjectClass(obj);
        jfieldID fid_key = env->GetFieldID(clazz, "key", "[B");
        jfieldID fid_id  = env->GetFieldID(clazz, "identifier", "I");
        jfieldID fid_sig = env->GetFieldID(clazz, "signature", "[B");

        jbyteArray jkey = static_cast<jbyteArray>(env->GetObjectField(obj, fid_key));
        jint id         = env->GetIntField(obj, fid_id);
        jbyteArray jsig = static_cast<jbyteArray>(env->GetObjectField(obj, fid_sig));

        auto kOpt   = to_key<_Bytes>(JNI_CONTEXT, jkey);
        auto sigOpt = to_key<_SigBytes>(JNI_CONTEXT, jsig);

        if (jkey) env->DeleteLocalRef(jkey);
        if (jsig) env->DeleteLocalRef(jsig);
        env->DeleteLocalRef(clazz);

        if (!kOpt || !sigOpt) return std::nullopt;

        gcrypt::sidkey<_Bytes, _SigBytes> ret;
        ret.data = *kOpt;
        ret.identifier = static_cast<uint32_t>(id);
        ret.signature = *sigOpt;
        return ret;
    }
    /// @brief GcryptIdKey[] (Java) -> std::vector<idkey<_Bytes>>
    template<std::size_t _Bytes>
    std::optional<std::vector<gcrypt::idkey<_Bytes>>>
    to_id_key_vector(JNI_PCONTEXT, jobjectArray array)
    {
        std::vector<gcrypt::idkey<_Bytes>> out;
        if (!array) return out;

        const jsize len = env->GetArrayLength(array);
        out.reserve(static_cast<std::size_t>(len));

        for (jsize i = 0; i < len; ++i)
        {
            detail::local_ref elem(env, env->GetObjectArrayElement(array, i));
            if (!elem) return std::nullopt;

            auto k = to_id_key<_Bytes>(JNI_CONTEXT, elem.get());
            if (!k) return std::nullopt;

            out.push_back(std::move(*k));
        }
        return out;
    }

    /// @brief GcryptSidKey[] (Java) -> std::vector<sidkey<_Bytes, _SigBytes>>
    template<std::size_t _Bytes, std::size_t _SigBytes>
    std::optional<std::vector<gcrypt::sidkey<_Bytes, _SigBytes>>>
    to_sid_key_vector(JNI_PCONTEXT, jobjectArray array)
    {
        std::vector<gcrypt::sidkey<_Bytes, _SigBytes>> out;
        if (!array) return out;

        const jsize len = env->GetArrayLength(array);
        out.reserve(static_cast<std::size_t>(len));

        for (jsize i = 0; i < len; ++i)
        {
            detail::local_ref elem(env, env->GetObjectArrayElement(array, i));
            if (!elem) return std::nullopt;

            auto k = to_sid_key<_Bytes, _SigBytes>(JNI_CONTEXT, elem.get());
            if (!k) return std::nullopt;

            out.push_back(std::move(*k));
        }
        return out;
    }
    std::optional<local_key_bundle> local_bundle(JNI_PCONTEXT, jobject jlkb)
    {
        if (!jlkb) return std::nullopt;

        jclass clazz = env->GetObjectClass(jlkb);
        if (!clazz) return std::nullopt;

        jfieldID fid_identityKey    = env->GetFieldID(clazz, "identityKey",        "L" JNI_key_pair_CLASSNAME_MAPPING ";");
        jfieldID fid_signedPreKey   = env->GetFieldID(clazz, "signedPreKey",       "L" JNI_key_pair_CLASSNAME_MAPPING ";");
        jfieldID fid_quantumPreKey  = env->GetFieldID(clazz, "quantumPreKey",      "L" JNI_key_pair_CLASSNAME_MAPPING ";");
        jfieldID fid_oneTimePreKeys = env->GetFieldID(clazz, "oneTimePreKeys",     "L" JAVA_MAP_PATH ";");
        jfieldID fid_oneTimeQuantum = env->GetFieldID(clazz, "oneTimeQuantumKeys", "L" JAVA_MAP_PATH ";");
        env->DeleteLocalRef(clazz);

        if (!fid_identityKey || !fid_signedPreKey || !fid_quantumPreKey ||
            !fid_oneTimePreKeys || !fid_oneTimeQuantum)
            return std::nullopt;

        jobject jIdentity = env->GetObjectField(jlkb, fid_identityKey);
        auto identity = to_key_pair<xckeypair>(JNI_CONTEXT, jIdentity);
        if (jIdentity) env->DeleteLocalRef(jIdentity);
        if (!identity) return std::nullopt;

        jobject jSigned = env->GetObjectField(jlkb, fid_signedPreKey);
        auto signedPk = to_key_pair<xcikeypair>(JNI_CONTEXT, jSigned);
        if (jSigned) env->DeleteLocalRef(jSigned);
        if (!signedPk) return std::nullopt;

        jobject jQuantum = env->GetObjectField(jlkb, fid_quantumPreKey);
        auto quantum = to_key_pair<qikeypair>(JNI_CONTEXT, jQuantum);
        if (jQuantum) env->DeleteLocalRef(jQuantum);
        if (!quantum) return std::nullopt;

        jobject jOtpk = env->GetObjectField(jlkb, fid_oneTimePreKeys);
        auto otpks = to_key_pair_map<xcikeypair>(JNI_CONTEXT, jOtpk);
        if (jOtpk) env->DeleteLocalRef(jOtpk);
        if (!otpks) return std::nullopt;

        jobject jOtqk = env->GetObjectField(jlkb, fid_oneTimeQuantum);
        auto otqks = to_key_pair_map<qikeypair>(JNI_CONTEXT, jOtqk);
        if (jOtqk) env->DeleteLocalRef(jOtqk);
        if (!otqks) return std::nullopt;

        return local_key_bundle{
            std::move(*identity),
            std::move(*signedPk),
            std::move(*quantum),
            std::move(*otpks),
            std::move(*otqks)
        };
    }
    
}