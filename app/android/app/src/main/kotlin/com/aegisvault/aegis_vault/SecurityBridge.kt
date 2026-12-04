package com.aegisvault.aegis_vault

import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.Context
import android.os.Build
import android.os.PersistableBundle
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.util.Base64
import android.view.WindowManager
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SecurityBridge(private val activity: FragmentActivity) : MethodChannel.MethodCallHandler {

    companion object {
        const val CHANNEL = "com.aegisvault/security"
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEY_ALIAS = "aegis_vault_biometric_vmk_wrap_v1"
        private const val PREFS_NAME = "aegis_vault_bio_prefs"
        private const val PREF_WRAPPED_VMK = "wrapped_vmk_b64"
        private const val PREF_WRAPPED_IV = "wrapped_vmk_iv_b64"
    }

    override fun onMethodCall(call: MethodCall, result: MethodChannel.Result) {
        when (call.method) {
            "enableScreenCaptureProtection" -> {
                activity.runOnUiThread {
                    activity.window.setFlags(
                        WindowManager.LayoutParams.FLAG_SECURE,
                        WindowManager.LayoutParams.FLAG_SECURE
                    )
                }
                result.success(true)
            }
            "isBiometricHardwareAvailable" -> {
                val bm = BiometricManager.from(activity)
                val status = bm.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                result.success(status == BiometricManager.BIOMETRIC_SUCCESS)
            }
            "wrapVmkWithBiometrics" -> {
                val vmkHex = call.argument<String>("vmkHex")
                val reason = call.argument<String>("reason") ?: "Enable biometric unlock"
                if (vmkHex.isNullOrEmpty()) {
                    result.error("INVALID_ARGS", "vmkHex is required", null)
                    return
                }
                wrapVmk(vmkHex, reason, result)
            }
            "authenticateAndUnwrapVmk" -> {
                val reason = call.argument<String>("reason") ?: "Unlock Aegis Vault"
                unwrapVmk(reason, result)
            }
            "clearBiometricWrap" -> {
                clearWrappedVmk()
                result.success(true)
            }
            "copySensitive" -> {
                val text = call.argument<String>("text") ?: ""
                copySensitiveToClipboard(text)
                result.success(true)
            }
            "clearClipboard" -> {
                clearClipboard()
                result.success(true)
            }
            else -> result.notImplemented()
        }
    }

    private fun generateHardwareKey(): SecretKey {
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, KEYSTORE_PROVIDER)
        val builder = KeyGenParameterSpec.Builder(
            KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                builder.setIsStrongBoxBacked(true)
                keyGenerator.init(builder.build())
                return keyGenerator.generateKey()
            } catch (_: Exception) {
                builder.setIsStrongBoxBacked(false)
            }
        }

        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    private fun getExistingKey(): SecretKey? {
        val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
        return ks.getKey(KEY_ALIAS, null) as? SecretKey
    }

    private fun wrapVmk(vmkHex: String, reason: String, result: MethodChannel.Result) {
        try {
            val key = generateHardwareKey()
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.ENCRYPT_MODE, key)

            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Aegis Vault")
                .setSubtitle(reason)
                .setNegativeButtonText("Cancel")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()

            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult) {
                        val authedCipher = authResult.cryptoObject?.cipher ?: return result.success(false)
                        val encrypted = authedCipher.doFinal(vmkHex.toByteArray(Charsets.UTF_8))
                        val prefs = activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                        prefs.edit()
                            .putString(PREF_WRAPPED_VMK, Base64.encodeToString(encrypted, Base64.NO_WRAP))
                            .putString(PREF_WRAPPED_IV, Base64.encodeToString(authedCipher.iv, Base64.NO_WRAP))
                            .apply()
                        result.success(true)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        result.success(false)
                    }
                }
            )
            prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
        } catch (e: Exception) {
            result.error("KEYSTORE_ERROR", e.message, null)
        }
    }

    private fun unwrapVmk(reason: String, result: MethodChannel.Result) {
        val prefs = activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        val wrappedB64 = prefs.getString(PREF_WRAPPED_VMK, null)
        val ivB64 = prefs.getString(PREF_WRAPPED_IV, null)
        val key = getExistingKey()

        if (wrappedB64 == null || ivB64 == null || key == null) {
            result.success(null)
            return
        }

        try {
            val iv = Base64.decode(ivB64, Base64.NO_WRAP)
            val wrapped = Base64.decode(wrappedB64, Base64.NO_WRAP)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))

            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Unlock Aegis Vault")
                .setSubtitle(reason)
                .setNegativeButtonText("Use Master Password")
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .build()

            val prompt = BiometricPrompt(
                activity,
                ContextCompat.getMainExecutor(activity),
                object : BiometricPrompt.AuthenticationCallback() {
                    override fun onAuthenticationSucceeded(authResult: BiometricPrompt.AuthenticationResult) {
                        val authedCipher = authResult.cryptoObject?.cipher ?: return result.success(null)
                        val plaintextBytes = authedCipher.doFinal(wrapped)
                        val hex = String(plaintextBytes, Charsets.UTF_8)
                        plaintextBytes.fill(0)
                        result.success(hex)
                    }

                    override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                        result.success(null)
                    }
                }
            )
            prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
        } catch (_: KeyPermanentlyInvalidatedException) {
            clearWrappedVmk()
            result.success(null)
        } catch (_: Exception) {
            result.success(null)
        }
    }

    private fun clearWrappedVmk() {
        val prefs = activity.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
        prefs.edit().clear().apply()
        try {
            val ks = KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
            if (ks.containsAlias(KEY_ALIAS)) {
                ks.deleteEntry(KEY_ALIAS)
            }
        } catch (_: Exception) {
        }
    }

    private fun copySensitiveToClipboard(secret: String) {
        val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("Aegis Vault Secret", secret)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        clipboard.setPrimaryClip(clip)
    }

    private fun clearClipboard() {
        val clipboard = activity.getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            clipboard.clearPrimaryClip()
        } else {
            clipboard.setPrimaryClip(ClipData.newPlainText("", ""))
        }
    }
}
