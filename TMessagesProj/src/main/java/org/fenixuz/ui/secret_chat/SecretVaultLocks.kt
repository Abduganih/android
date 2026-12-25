package org.fenixuz.ui.secret_chat

import org.fenixuz.ui.lock.LockCredential
import org.fenixuz.ui.lock.LockEditor
import org.fenixuz.ui.lock.LockTexts
import org.fenixuz.utils.LanguageCode
import org.fenixuz.utils.Password
import org.telegram.messenger.MessagesController
import org.telegram.messenger.UserConfig

/**
 * Adapters connecting each independent vault record to Novagram's shared passcode UI.
 * Each adapter is permanently bound to one vault; no credential can unlock the other vault.
 */
object SecretVaultLocks {
    @JvmStatic
    fun credential(vault: SecretVault): LockCredential = object : LockCredential {
        override val type: Int? get() = SecretVaultStorage.passcodeType(vault)
        override val fingerPrint: Boolean
            get() = SecretVaultStorage.passcodeFingerPrint(vault) && Password.isFingerprintHardwareAvailable()
        override fun check(input: String): Boolean = SecretVaultStorage.verifyPasscode(vault, input)
        override val vibrate: Boolean get() = true
        override val texts: LockTexts get() = lockTexts()
    }

    @JvmStatic
    fun editor(vault: SecretVault): LockEditor = object : LockEditor {
        override fun hasPassword(): Boolean = SecretVaultStorage.hasPasscode(vault)
        override fun currentType(): Int? = SecretVaultStorage.passcodeType(vault)
        override fun currentFingerPrint(): Boolean = SecretVaultStorage.passcodeFingerPrint(vault)
        override fun check(input: String): Boolean = SecretVaultStorage.verifyPasscode(vault, input)
        override fun save(password: String, type: Int, fingerPrint: Boolean) {
            SecretVaultStorage.savePasscode(vault, password, type, fingerPrint)
        }
        override fun remove() {
            SecretVaultStorage.removePasscode(vault)
            val ids = SecretVaultStorage.clearDialogs(vault).toCollection(ArrayList())
            if (ids.isNotEmpty()) {
                MessagesController.getInstance(UserConfig.selectedAccount)
                    .addDialogToFolder(ids, 0, -1, null, 0)
            }
        }
        override val texts: LockTexts get() = lockTexts()
    }

    private fun lockTexts() = LockTexts(
        title = LanguageCode.getMyTitles(213),
        enterCode = LanguageCode.getMyTitles(450),
        enterCodeOrFingerprint = LanguageCode.getMyTitles(451),
        createPin = LanguageCode.getMyTitles(463),
        createPassword = LanguageCode.getMyTitles(464),
        forgotCode = LanguageCode.getMyTitles(465),
        changeInfo = LanguageCode.getMyTitles(466)
    )
}
