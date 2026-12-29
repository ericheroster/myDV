package com.github.mytv.dv.auth

import android.content.Context
import android.security.KeyPairGeneratorSpec
import android.util.Base64
import java.math.BigInteger
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.util.Date
import java.util.concurrent.TimeUnit
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import javax.security.auth.x500.X500Principal

/**
 * Android 5.x (API 21/22) implementation of [EncryptedSessionStore.SessionCryptoEngine].
 *
 * `android.security.keystore.KeyGenParameterSpec` only exists from API 23, so on Android 5.x an AES
 * key cannot be created inside Android Keystore directly. This engine keeps a non-exportable RSA key
 * pair in Android Keystore (API 18+ via [KeyPairGeneratorSpec]) and uses it to wrap a randomly
 * generated AES-256 key. Only the wrapped key is written to private preferences, so the AES key
 * never reaches disk in the clear while the RSA private key never leaves the keystore.
 *
 * There is deliberately no software-only fallback: on a ROM whose keystore rejects RSA key
 * generation this engine throws, and [EncryptedSessionStore] reports a storage failure instead of
 * silently persisting the session cookie in plain text.
 */
internal class LegacyRsaWrappedAesEngine(
    context: Context,
) : EncryptedSessionStore.SessionCryptoEngine {

    private val appContext = context.applicationContext

    private val preferences by lazy {
        appContext.getSharedPreferences(PREFERENCES_NAME, Context.MODE_PRIVATE)
    }

    override fun encrypt(plaintext: ByteArray): EncryptedSessionStore.EncryptedPayload {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, aesKey())
        return EncryptedSessionStore.EncryptedPayload(cipher.iv, cipher.doFinal(plaintext))
    }

    override fun decrypt(iv: ByteArray, ciphertext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, aesKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        return cipher.doFinal(ciphertext)
    }

    @Synchronized
    override fun deleteKey() {
        preferences.edit().remove(WRAPPED_KEY).commit()
        runCatching {
            val store = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (store.containsAlias(KEY_ALIAS)) {
                store.deleteEntry(KEY_ALIAS)
            }
        }
    }

    /** Returns the session AES key, creating and persisting it on first use. */
    @Synchronized
    private fun aesKey(): SecretKey {
        val persisted = preferences.getString(WRAPPED_KEY, null)
        if (persisted != null) {
            val wrapped = Base64.decode(persisted, Base64.NO_WRAP)
            val cipher = Cipher.getInstance(RSA_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, rsaKeyPair().private)
            }
            return SecretKeySpec(cipher.doFinal(wrapped), AES_ALGORITHM)
        }
        val generated = KeyGenerator.getInstance(AES_ALGORITHM)
            .apply { init(AES_KEY_BITS) }
            .generateKey()
        val cipher = Cipher.getInstance(RSA_TRANSFORMATION).apply {
            init(Cipher.ENCRYPT_MODE, rsaKeyPair().public)
        }
        val wrapped = cipher.doFinal(generated.encoded)
        val persistedOk = preferences.edit()
            .putString(WRAPPED_KEY, Base64.encodeToString(wrapped, Base64.NO_WRAP))
            .commit()
        check(persistedOk) { "unable to persist the wrapped session key" }
        return generated
    }

    @Synchronized
    private fun rsaKeyPair(): KeyPair {
        val store = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        // getKey/getCertificate is used instead of getEntry: several Android 5 vendor ROMs return
        // null or throw for getEntry(alias, null) while both accessors work.
        val privateKey = store.getKey(KEY_ALIAS, null) as? PrivateKey
        val certificate = store.getCertificate(KEY_ALIAS)
        if (privateKey != null && certificate != null) {
            return KeyPair(certificate.publicKey, privateKey)
        }
        val generator = KeyPairGenerator.getInstance(RSA_ALGORITHM, KEYSTORE_PROVIDER)
        generator.initialize(rsaSpec())
        return generator.generateKeyPair()
    }

    private fun rsaSpec(): KeyPairGeneratorSpec {
        val now = System.currentTimeMillis()
        return KeyPairGeneratorSpec.Builder(appContext)
            .setAlias(KEY_ALIAS)
            .setSubject(X500Principal(KEY_SUBJECT))
            .setSerialNumber(BigInteger.ONE)
            .setKeySize(RSA_KEY_BITS)
            .setKeyType(RSA_ALGORITHM)
            .setStartDate(Date(now - TimeUnit.DAYS.toMillis(1)))
            .setEndDate(Date(now + TimeUnit.DAYS.toMillis(KEY_VALIDITY_DAYS)))
            .build()
    }

    private companion object {
        const val PREFERENCES_NAME = "session_key"
        const val WRAPPED_KEY = "wrapped_aes_key"
        const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        // Distinct from EncryptedSessionStore's AES alias so a 5.x -> 6.0 upgrade cannot collide.
        const val KEY_ALIAS = "mydv_session_wrap_v1"
        const val KEY_SUBJECT = "CN=myDV Session Key"
        const val RSA_ALGORITHM = "RSA"
        const val RSA_KEY_BITS = 2048
        const val RSA_TRANSFORMATION = "RSA/ECB/PKCS1Padding"
        const val AES_ALGORITHM = "AES"
        const val AES_KEY_BITS = 256
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val GCM_TAG_BITS = 128
        const val KEY_VALIDITY_DAYS = 7300L
    }
}
