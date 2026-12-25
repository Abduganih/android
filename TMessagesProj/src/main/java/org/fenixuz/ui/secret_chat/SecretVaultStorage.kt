package org.fenixuz.ui.secret_chat

import android.content.Context
import android.util.Base64
import com.google.gson.Gson
import org.telegram.messenger.ApplicationLoader
import org.telegram.messenger.ContactsController
import org.telegram.messenger.UserConfig
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec

/**
 * Independent, device-local storage for the two hidden Novagram vaults.
 *
 * This class deliberately does not assign Telegram folder IDs. Folder membership and UI routing
 * must be handled by the dialog controller so a second vault cannot accidentally leak into the
 * ordinary dialog list. Vault ONE imports the existing secret_dialog_ids / secret_password data.
 */
enum class SecretVault(val index: Int, val folderId: Int) {
    ONE(1, 100),
    TWO(2, 101)
}

data class VaultPasscodeRecord(
    val salt: String,
    val hash: String,
    val iterations: Int,
    val type: Int,
    val fingerPrint: Boolean
)

object SecretVaultStorage {
    const val FIRST_FOLDER_ID = 100
    const val SECOND_FOLDER_ID = 101

    @JvmStatic
    fun isSecretFolder(folderId: Int): Boolean =
        folderId == FIRST_FOLDER_ID || folderId == SECOND_FOLDER_ID

    @JvmStatic
    fun vaultForFolder(folderId: Int): SecretVault? =
        SecretVault.values().firstOrNull { it.folderId == folderId }

    private const val PREFS = "db"
    private const val ITERATIONS = 210_000
    private const val SALT_BYTES = 16
    private const val KEY_BYTES = 32
    private const val LEGACY_PASSWORD_KEY = "secret_password"
    private const val LEGACY_IDS_KEY = "secret_dialog_ids"

    private val prefs = ApplicationLoader.applicationContext
        .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val gson = Gson()
    private val random = SecureRandom()
    private val ids = SecretVault.values().associateWith { loadIds(it) }.toMutableMap()
    private val snapshots = SecretVault.values().associateWith { ids[it]!!.toLongArray() }.toMutableMap()

    @Synchronized
    fun dialogIds(vault: SecretVault): LongArray = snapshots[vault]?.clone() ?: LongArray(0)

    fun contains(vault: SecretVault, dialogId: Long): Boolean =
        snapshots[vault]?.contains(dialogId) == true

    @Synchronized
    fun addDialog(vault: SecretVault, dialogId: Long) {
        val set = ids[vault] ?: return
        if (set.add(dialogId)) persistIds(vault, set)
    }

    @Synchronized
    fun removeDialog(vault: SecretVault, dialogId: Long) {
        val set = ids[vault] ?: return
        if (set.remove(dialogId)) persistIds(vault, set)
    }

    @Synchronized
    fun clearDialogs(vault: SecretVault): LongArray {
        val set = ids[vault] ?: return LongArray(0)
        val removed = set.toLongArray()
        set.clear()
        persistIds(vault, set)
        return removed
    }

    @Synchronized
    fun savePasscode(vault: SecretVault, passcode: String, type: Int, fingerPrint: Boolean) {
        require(passcode.isNotEmpty()) { "Passcode must not be empty" }
        val salt = ByteArray(SALT_BYTES).also(random::nextBytes)
        val derived = derive(passcode, salt, ITERATIONS)
        val record = VaultPasscodeRecord(
            salt = Base64.encodeToString(salt, Base64.NO_WRAP),
            hash = Base64.encodeToString(derived, Base64.NO_WRAP),
            iterations = ITERATIONS,
            type = type,
            fingerPrint = fingerPrint
        )
        prefs.edit().putString(passwordKey(vault), gson.toJson(record)).apply()
    }

    fun hasPasscode(vault: SecretVault): Boolean = readRecord(vault) != null || (vault == SecretVault.ONE && readLegacyPasscode() != null)

    @Synchronized
    fun verifyPasscode(vault: SecretVault, passcode: String): Boolean {
        val record = readRecord(vault)
        if (record != null) {
            return try {
                val salt = Base64.decode(record.salt, Base64.NO_WRAP)
                val expected = Base64.decode(record.hash, Base64.NO_WRAP)
                val actual = derive(passcode, salt, record.iterations)
                MessageDigest.isEqual(expected, actual)
            } catch (_: Exception) {
                false
            }
        }

        // Backward-compatible one-time migration: preserve the existing vault-one passcode and settings,
        // then replace its plaintext JSON with a salted PBKDF2 hash after the first successful unlock.
        if (vault == SecretVault.ONE) {
            val legacy = readLegacyPasscode()
            if (legacy != null && legacy.password == passcode) {
                savePasscode(vault, passcode, legacy.type, legacy.fingerPrint)
                prefs.edit().remove(LEGACY_PASSWORD_KEY).apply()
                return true
            }
        }
        return false
    }

    fun passcodeType(vault: SecretVault): Int? = readRecord(vault)?.type
        ?: if (vault == SecretVault.ONE) readLegacyPasscode()?.type else null

    fun passcodeFingerPrint(vault: SecretVault): Boolean = readRecord(vault)?.fingerPrint
        ?: if (vault == SecretVault.ONE) readLegacyPasscode()?.fingerPrint ?: false else false

    @Synchronized
    fun setPasscodeFingerPrint(vault: SecretVault, enabled: Boolean) {
        val record = readRecord(vault)
        if (record != null) {
            prefs.edit().putString(passwordKey(vault), gson.toJson(record.copy(fingerPrint = enabled))).apply()
            return
        }
        if (vault == SecretVault.ONE) {
            val legacy = readLegacyPasscode() ?: return
            prefs.edit().putString(
                LEGACY_PASSWORD_KEY,
                gson.toJson(legacy.copy(fingerPrint = enabled))
            ).apply()
        }
    }

    @Synchronized
    fun removePasscode(vault: SecretVault) {
        prefs.edit().remove(passwordKey(vault)).apply()
        if (vault == SecretVault.ONE) prefs.edit().remove(LEGACY_PASSWORD_KEY).apply()
    }

    private fun derive(passcode: String, salt: ByteArray, iterations: Int): ByteArray {
        val spec = PBEKeySpec(passcode.toCharArray(), salt, iterations, KEY_BYTES * 8)
        return try {
            SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256").generateSecret(spec).encoded
        } finally {
            spec.clearPassword()
        }
    }

    private fun readRecord(vault: SecretVault): VaultPasscodeRecord? {
        val json = prefs.getString(passwordKey(vault), null) ?: return null
        return try { gson.fromJson(json, VaultPasscodeRecord::class.java) } catch (_: Exception) { null }
    }

    private fun readLegacyPasscode(): SecretPasswordModule? {
        val json = prefs.getString(LEGACY_PASSWORD_KEY, null) ?: return null
        return try { gson.fromJson(json, SecretPasswordModule::class.java) } catch (_: Exception) { null }
    }

    private fun passwordKey(vault: SecretVault) = "secret_vault_${vault.index}_passcode"
    private fun idsKey(vault: SecretVault) = "secret_vault_${vault.index}_dialog_ids"

    private fun loadIds(vault: SecretVault): MutableSet<Long> {
        val json = prefs.getString(idsKey(vault), null)
        if (!json.isNullOrEmpty()) {
            return try {
                (gson.fromJson(json, LongArray::class.java) ?: LongArray(0)).toMutableSet()
            } catch (_: Exception) { mutableSetOf() }
        }
        if (vault == SecretVault.ONE) {
            val legacy = prefs.getString(LEGACY_IDS_KEY, null)
            if (!legacy.isNullOrEmpty()) {
                val imported = try {
                    (gson.fromJson(legacy, LongArray::class.java) ?: LongArray(0)).toMutableSet()
                } catch (_: Exception) { mutableSetOf() }
                prefs.edit().putString(idsKey(vault), gson.toJson(imported.toLongArray())).apply()
                return imported
            }
        }
        return mutableSetOf()
    }

    private fun persistIds(vault: SecretVault, set: Set<Long>) {
        val snapshot = set.toLongArray()
        snapshots[vault] = snapshot
        prefs.edit().putString(idsKey(vault), gson.toJson(snapshot)).apply()
        ContactsController.getInstance(UserConfig.selectedAccount).rebuildSecretFilteredSections()
    }
}
