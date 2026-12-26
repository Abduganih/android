package org.fenixuz.ui.secret_chat

import android.content.Context
import android.view.View
import android.os.Bundle
import org.fenixuz.ui.lock.codeOnly
import org.fenixuz.utils.Password
import org.telegram.messenger.LocaleController
import org.telegram.messenger.R
import org.telegram.ui.ActionBar.AlertDialog
import org.telegram.ui.ActionBar.BaseFragment
import org.telegram.ui.ActionBar.Theme
import org.telegram.ui.Cells.TextCheckCell
import org.telegram.ui.Components.UItem
import org.telegram.ui.Components.UniversalAdapter
import org.telegram.ui.Components.UniversalFragment

/**
 * Settings for one independently protected vault. This screen deliberately receives a vault identity;
 * it never reads or changes the other vault's passcode or membership list.
 */
class SecretVaultSettingsScreen(
    private val vault: SecretVault
) : UniversalFragment() {

    private val TURN_ON = 1
    private val CHANGE_CODE = 2
    private val TURN_OFF = 3
    private val OPEN_VAULT = 4

    private fun title(): String = if (vault == SecretVault.ONE) "Maxfiy chat 1" else "Maxfiy chat 2"

    override fun getTitle(): CharSequence = title()

    override fun createView(context: Context): View {
        val view = super.createView(context)
        listView.setSections()
        listView.adapter.setApplyBackground(false)
        actionBar.setAdaptiveBackground(listView)
        return view
    }

    override fun onResume() {
        super.onResume()
        listView?.adapter?.update(true)
    }

    override fun fillItems(items: ArrayList<UItem>, adapter: UniversalAdapter) {
        items.add(UItem.asTopView(title(), R.raw.utyan_passcode))
        if (!SecretVaultStorage.hasPasscode(vault)) {
            items.add(UItem.asButton(TURN_ON, "Yangi parol o‘rnatish").accent())
            items.add(UItem.asShadow(null))
            return
        }
        items.add(UItem.asButton(OPEN_VAULT, "Maxfiy chatlarni ochish").accent())
        items.add(UItem.asButton(CHANGE_CODE, "Parolni almashtirish"))
        if (Password.isFingerprintHardwareAvailable()) {
            items.add(
                UItem.asCheck(TURN_ON + 10, "Barmoq izi bilan ochish")
                    .setChecked(SecretVaultStorage.passcodeFingerPrint(vault))
            )
        }
        items.add(UItem.asButton(TURN_OFF, "Ushbu maxfiy bo‘limni o‘chirish").red())
        items.add(UItem.asShadow("Bu amal faqat ${title()} sozlamalariga ta’sir qiladi."))
    }

    override fun onClick(item: UItem, view: View, position: Int, x: Float, y: Float) {
        when (item.id) {
            OPEN_VAULT -> {
                val args = Bundle().apply { putInt("folderId", vault.folderId) }
                presentFragment(org.telegram.ui.DialogsActivity(args))
            }
            TURN_ON, CHANGE_CODE -> presentFragment(
                SecretPasscodeScreen(SecretVaultLocks.editor(vault), SecretPasswordType.SET_NEW)
            )
            TURN_ON + 10 -> {
                val enabled = !SecretVaultStorage.passcodeFingerPrint(vault)
                SecretVaultStorage.setPasscodeFingerPrint(vault, enabled)
                (view as? TextCheckCell)?.isChecked = enabled
            }
            TURN_OFF -> confirmTurnOff()
        }
    }

    // UniversalFragment's Java callback uses platform types; nullable parameters
    // make this Kotlin override compatible with its Java signature.
    override fun onLongClick(item: UItem?, view: View?, position: Int, x: Float, y: Float): Boolean {
        return false
    }

    private fun confirmTurnOff() {
        val context = parentActivity ?: return
        val dialog = AlertDialog.Builder(context, resourceProvider)
            .setTitle("Maxfiy bo‘limni o‘chirish")
            .setMessage("${title()} paroli va uning alohida chatlar ro‘yxati o‘chirilsinmi?")
            .setNegativeButton(LocaleController.getString(R.string.Cancel), null)
            .setPositiveButton("O‘chirish") { _, _ ->
                SecretVaultLocks.editor(vault).remove()
                listView?.adapter?.update(true)
            }
            .create()
        showDialog(dialog)
        (dialog.getButton(AlertDialog.BUTTON_POSITIVE) as? android.widget.TextView)
            ?.setTextColor(Theme.getColor(Theme.key_text_RedBold, resourceProvider))
    }

    companion object {
        @JvmStatic
        fun open(fragment: BaseFragment, vault: SecretVault) {
            val openSettings = Runnable {
                fragment.presentFragment(SecretVaultSettingsScreen(vault), false, true)
            }
            if (SecretVaultStorage.hasPasscode(vault)) {
                SecretLockScreenDialog.askCode(
                    fragment,
                    SecretVaultLocks.credential(vault).codeOnly(),
                    SecretLockScreenDialog.UNLOCK_BEHIND,
                    openSettings
                )
            } else {
                fragment.presentFragment(SecretVaultSettingsScreen(vault))
            }
        }
    }
}
