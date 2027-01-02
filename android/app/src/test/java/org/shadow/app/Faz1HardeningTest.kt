package org.shadow.app

import android.content.SharedPreferences
import android.hardware.usb.UsbConstants
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.shadow.app.security.DeviceSecurityShield
import org.shadow.app.security.EncryptedShieldPrefs
import org.shadow.app.security.EnrolledFido2UsbRecord
import org.shadow.app.security.HardwareKeystore
import org.shadow.app.security.SnatchDecision
import org.shadow.app.security.SnatchMotionClassifier
import org.shadow.app.security.SnatchSensitivity
import org.shadow.app.security.UsbDeviceProfile
import org.shadow.app.security.UsbInterfaceSpec
import org.shadow.app.security.UsbTrapDecision

/**
 * Faz 1 Real-World Hardening JVM Unit Test Suite:
 * 1. `SnatchMotionClassifierTest` — 8 synthetic physics scenarios (drop, shake, putdown, bus bump, stairs, snatch-and-run, violent wrench, gyroless fallback).
 * 2. `UsbTrapPolicyTest` — Zero-Auto-Whitelist BadUSB composite rejection (even with spoofed YubiKey VID/PID!), enrolled FIDO2 10s CTAP2 grace, RNode locked-vs-unlocked, pure charging exemption.
 * 3. `HardwareKeystoreRecoveryTest` — K3 130-bit Crockford Recovery Code PBKDF2-HMAC-SHA256 + AES-256-GCM roundtrip & wrong-code rejection.
 */
class Faz1HardeningTest {

    // ===== 1. Anti-Snatch v2 Biomechanical Physics Tests (8 scenarios) =====

    @Test
    fun snatchV2_rejectsPhoneDropWithFreeFallAndStillness() {
        val c = SnatchMotionClassifier(SnatchSensitivity.SMART_SNATCH, hasGyroscope = true)
        var t = 1000L
        // 220 ms free-fall (|a_total| ~ 0.6 m/s²)
        repeat(11) {
            c.onAccelerometer(0.2f, 0.3f, 0.4f, t)
            c.onLinearAcceleration(0.4f, 0.2f, 0.3f, t)
            t += 20L
        }
        // Floor impact spike + tumble gyro
        c.onAccelerometer(0f, 0f, 45f, t)
        c.onGyroscope(4.0f, 6.0f, 3.0f, t)
        c.onLinearAcceleration(35f, 12f, 15f, t)
        t += 20L
        c.onLinearAcceleration(30f, 10f, 8f, t)
        t += 20L
        // Phone lies stationary on floor for 720 ms
        var verdict = SnatchDecision.NONE
        repeat(37) {
            c.onAccelerometer(0f, 0f, 9.81f, t)
            c.onGyroscope(0.05f, 0.05f, 0.02f, t)
            val d = c.onLinearAcceleration(0.3f, 0.2f, 0.2f, t)
            if (d != SnatchDecision.NONE) verdict = d
            t += 20L
        }
        assertEquals(SnatchDecision.REJECT_DROP, verdict)
        assertFalse(SnatchMotionClassifier.isLockDecision(verdict))
    }

    @Test
    fun snatchV2_rejectsVigorousHandShakeAndTablePutDown() {
        val c = SnatchMotionClassifier(SnatchSensitivity.SMART_SNATCH, hasGyroscope = true)
        var t = 1000L
        // Steady in hand (no free-fall)
        repeat(10) {
            c.onAccelerometer(0f, 0f, 9.81f, t)
            c.onLinearAcceleration(0.5f, 0.5f, 0.5f, t)
            t += 20L
        }
        // Quick sharp wrist shake (2 impulse samples), then user stops and looks at screen
        c.onGyroscope(6.5f, 2.0f, 1.0f, t)
        c.onLinearAcceleration(30f, 5f, 2f, t)
        t += 20L
        c.onLinearAcceleration(28f, 4f, 3f, t)
        t += 20L
        var verdict = SnatchDecision.NONE
        repeat(37) {
            c.onAccelerometer(0f, 0f, 9.81f, t)
            c.onGyroscope(0.2f, 0.1f, 0.1f, t)
            val d = c.onLinearAcceleration(0.6f, 0.4f, 0.3f, t)
            if (d != SnatchDecision.NONE) verdict = d
            t += 20L
        }
        assertEquals(SnatchDecision.REJECT_SHAKE_OR_PUTDOWN, verdict)
        assertFalse(SnatchMotionClassifier.isLockDecision(verdict))
    }

    @Test
    fun snatchV2_rejectsBusPotholeAndNormalStairsWalking() {
        val c = SnatchMotionClassifier(SnatchSensitivity.SMART_SNATCH, hasGyroscope = true)
        var t = 1000L
        // Single-frame pothole spike (< 2 samples) -> must stay IDLE!
        c.onAccelerometer(0f, 0f, 9.81f, t)
        assertEquals(SnatchDecision.NONE, c.onLinearAcceleration(33f, 2f, 1f, t))
        t += 120L
        // Stairs / walking (~8-14 m/s² periodic, below impulse threshold)
        repeat(60) { i ->
            c.onAccelerometer(0f, 0f, 9.81f, t)
            c.onGyroscope(1.2f, 0.8f, 0.5f, t)
            val step = if (i % 6 == 0) 13.5f else 3.0f
            assertEquals(SnatchDecision.NONE, c.onLinearAcceleration(step, 1.5f, 1.0f, t))
            t += 20L
        }
    }

    @Test
    fun snatchV2_locksImmediatelyOnRealSnatchAndRun() {
        val c = SnatchMotionClassifier(SnatchSensitivity.SMART_SNATCH, hasGyroscope = true)
        var t = 2000L
        // User reading calmly in hand
        repeat(10) {
            c.onAccelerometer(0f, 0f, 9.81f, t)
            c.onLinearAcceleration(0.4f, 0.3f, 0.2f, t)
            t += 20L
        }
        // Thief grabs phone with strong twist + sustained pull
        c.onAccelerometer(15f, 25f, 12f, t)
        c.onGyroscope(7.5f, 4.2f, 3.0f, t)
        c.onLinearAcceleration(34f, 10f, 8f, t)
        t += 20L
        c.onGyroscope(6.8f, 3.8f, 2.5f, t)
        c.onLinearAcceleration(31f, 9f, 7f, t)
        t += 20L
        // Thief sprints away (sustained 5–9 m/s² running stride oscillation for 720 ms)
        var verdict = SnatchDecision.NONE
        repeat(37) { i ->
            c.onAccelerometer(4f, 8f, 12f, t)
            val runVal = if (i % 3 == 0) 8.5f else 4.8f
            val d = c.onLinearAcceleration(runVal, 3.5f, 2.5f, t)
            if (d != SnatchDecision.NONE) verdict = d
            t += 20L
        }
        assertEquals(SnatchDecision.LOCK_SNATCH_AND_RUN, verdict)
        assertTrue(SnatchMotionClassifier.isLockDecision(verdict))
    }

    @Test
    fun snatchV2_locksOnViolentWrenchAndSupportsGyrolessBudgetPhones() {
        val c = SnatchMotionClassifier(SnatchSensitivity.SMART_SNATCH, hasGyroscope = true)
        var t = 3000L
        repeat(5) {
            c.onAccelerometer(0f, 0f, 9.81f, t)
            c.onLinearAcceleration(0.2f, 0.2f, 0.2f, t)
            t += 20L
        }
        c.onGyroscope(10.5f, 3.0f, 2.0f, t)
        c.onLinearAcceleration(60f, 10f, 5f, t)
        t += 20L
        c.onLinearAcceleration(42f, 8f, 4f, t)
        t += 20L
        var verdict = SnatchDecision.NONE
        repeat(37) {
            val d = c.onLinearAcceleration(3.8f, 1.5f, 1.0f, t)
            if (d != SnatchDecision.NONE) verdict = d
            t += 20L
        }
        assertEquals(SnatchDecision.LOCK_VIOLENT_WRENCH, verdict)

        // Gyroless budget phone fallback using raw accelerometer alpha=0.80 gravity filter
        val budget = SnatchMotionClassifier(SnatchSensitivity.SMART_SNATCH, hasGyroscope = false)
        var bt = 4000L
        repeat(15) {
            budget.onAccelerometer(0f, 0f, 9.81f, bt, deriveLinearFallback = true)
            bt += 20L
        }
        // Sudden violent snatch + fleeing without gyro
        budget.onAccelerometer(45f, 25f, 20f, bt, deriveLinearFallback = true)
        bt += 20L
        budget.onAccelerometer(48f, 28f, 22f, bt, deriveLinearFallback = true)
        bt += 20L
        var budgetVerdict = SnatchDecision.NONE
        repeat(38) { i ->
            val swing = if (i % 2 == 0) 9.0f else -9.0f
            val d = budget.onAccelerometer(swing, 6.0f, 9.81f + 4.5f, bt, deriveLinearFallback = true)
            if (d != SnatchDecision.NONE) budgetVerdict = d
            bt += 20L
        }
        assertTrue(
            "Budget gyroless phone must still detect real snatch, got $budgetVerdict",
            SnatchMotionClassifier.isLockDecision(budgetVerdict)
        )
    }

    // ===== 2. K4 Zero-Auto-Whitelist BadUSB & USB Trap Policy Tests =====

    @Test
    fun usbTrap_rejectsBadUsbEvenWhenSpoofingEnrolledYubiKeyVidPidSerial() {
        val enrolled = EnrolledFido2UsbRecord(vendorId = 0x1050, productId = 0x0407, serialNumber = "YK-998877")
        // Attacker builds a Flipper/BadUSB composite cloning exact YubiKey VID/PID/serial + HID Boot Keyboard!
        val spoofedBadUsb = UsbDeviceProfile(
            vendorId = 0x1050,
            productId = 0x0407,
            serialNumber = "YK-998877",
            interfaces = listOf(
                UsbInterfaceSpec(UsbConstants.USB_CLASS_HID, 0, 0), // FIDO HID
                UsbInterfaceSpec(UsbConstants.USB_CLASS_HID, 1, 1), // HID Boot Keyboard injection!
            ),
        )
        assertEquals(
            UsbTrapDecision.REJECT_BADUSB_COMPOSITE_HOSTILE,
            DeviceSecurityShield.evaluateUsbDeviceAttachment(
                device = spoofedBadUsb,
                isVaultUnlocked = false,
                enrolledFido2 = enrolled,
                rnodeApprovedForUnlocked = false,
            )
        )

        // Genuine enrolled FIDO2 key (pure non-boot HID 0x03/0/0 ONLY) -> 10s CTAP2 grace window
        val genuineYubiKey = UsbDeviceProfile(
            vendorId = 0x1050,
            productId = 0x0407,
            serialNumber = "YK-998877",
            interfaces = listOf(UsbInterfaceSpec(UsbConstants.USB_CLASS_HID, 0, 0)),
        )
        assertEquals(
            UsbTrapDecision.ALLOW_ENROLLED_FIDO2_GRACE_10S,
            DeviceSecurityShield.evaluateUsbDeviceAttachment(
                device = genuineYubiKey,
                isVaultUnlocked = false,
                enrolledFido2 = enrolled,
                rnodeApprovedForUnlocked = false,
            )
        )

        // Unenrolled random FIDO key -> NOT auto-whitelisted!
        val strangerKey = genuineYubiKey.copy(serialNumber = "STRANGER-001")
        assertEquals(
            UsbTrapDecision.TRIGGER_HOST_DATA_TRAP,
            DeviceSecurityShield.evaluateUsbDeviceAttachment(
                device = strangerKey,
                isVaultUnlocked = false,
                enrolledFido2 = enrolled,
                rnodeApprovedForUnlocked = false,
            )
        )
    }

    @Test
    fun usbTrap_neverExemptsRNodeWhenLockedAndDistinguishesWallChargeFromDataHost() {
        val rnodeDevice = UsbDeviceProfile(
            vendorId = 0x10C4,
            productId = 0xEA60,
            serialNumber = "RNODE-1",
            interfaces = listOf(UsbInterfaceSpec(UsbConstants.USB_CLASS_VENDOR_SPEC, 0, 0)),
        )
        // Locked vault -> RNode NEVER exempted!
        assertEquals(
            UsbTrapDecision.TRIGGER_HOST_DATA_TRAP,
            DeviceSecurityShield.evaluateUsbDeviceAttachment(
                device = rnodeDevice,
                isVaultUnlocked = false,
                enrolledFido2 = null,
                rnodeApprovedForUnlocked = true,
            )
        )
        // Unlocked vault + explicit user "Connect RNode" -> allowed!
        assertEquals(
            UsbTrapDecision.ALLOW_RNODE_UNLOCKED_ONLY,
            DeviceSecurityShield.evaluateUsbDeviceAttachment(
                device = rnodeDevice,
                isVaultUnlocked = true,
                enrolledFido2 = null,
                rnodeApprovedForUnlocked = true,
            )
        )
        // Wall charger (connected=true, all data flags false) -> NOT a data host!
        assertFalse(
            DeviceSecurityShield.isUsbStateDataHost(
                connected = true,
                configured = false,
                adb = false,
                mtp = false,
                ptp = false,
                rndis = false,
                accessory = false,
                hostConnected = false,
            )
        )
        // Cellebrite/PC ADB or MTP data host -> IS a data host!
        assertTrue(
            DeviceSecurityShield.isUsbStateDataHost(
                connected = true,
                configured = true,
                adb = false,
                mtp = true,
                ptp = false,
                rndis = false,
                accessory = false,
                hostConnected = false,
            )
        )
    }

    // ===== 3. K3 Biometric Re-Enrollment 130-Bit Hardware Recovery Code Tests =====

    @Test
    fun hardwareRecoveryCode_sealsAndUnseals32BytePepperAndRejectsWrongCode() {
        val code = HardwareKeystore.generateHardwareRecoveryCode()
        assertTrue("Expected Crockford recovery code >= 26 symbols", code.replace("-", "").length == 26)
        val rawPepper = ByteArray(32) { (it * 7 + 13).toByte() }
        val sealed = HardwareKeystore.sealPepperWithRecoveryCode(rawPepper, code.toCharArray())
        // Test case/hyphen/Crockford O->0 I->1 normalization tolerance!
        val messyUserInput = code.lowercase().replace("-", " ").replace('0', 'o').replace('1', 'l')
        val recovered = HardwareKeystore.unsealPepperWithRecoveryCode(sealed, messyUserInput.toCharArray())
        assertNotNull(recovered)
        assertArrayEquals(rawPepper, recovered)

        // Wrong recovery code must fail GCM authentication cleanly!
        val wrong = HardwareKeystore.unsealPepperWithRecoveryCode(sealed, "AAAA-BBBB-CCCC-DDDD-EEEE-FFFF-GG".toCharArray())
        assertNull(wrong)
    }

    // ===== 4. Y6 EncryptedShieldPrefs Forensic Migration Tests =====

    @Test
    fun encryptedShieldPrefs_migratesAllLegacyPlaintextKeysIntoK0AndRemovesThem() {
        val backing = linkedMapOf<String, Any?>(
            "usb_wipe_when_locked" to true,
            "snatch_lock_enabled" to true,
            "hard_kill_on_lock" to true,
            "auth_bound_pepper_enabled" to true,
            "prefer_passphrase_pad" to false,
            "vault_slab_mib" to 64,
        )
        val fakeSp = object : SharedPreferences {
            override fun getAll(): MutableMap<String, *> = LinkedHashMap(backing)
            override fun getString(key: String?, defValue: String?): String? = backing[key] as? String ?: defValue
            override fun getStringSet(key: String?, defValues: MutableSet<String>?): MutableSet<String>? = defValues
            override fun getInt(key: String?, defValue: Int): Int = (backing[key] as? Number)?.toInt() ?: defValue
            override fun getLong(key: String?, defValue: Long): Long = (backing[key] as? Number)?.toLong() ?: defValue
            override fun getFloat(key: String?, defValue: Float): Float = (backing[key] as? Number)?.toFloat() ?: defValue
            override fun getBoolean(key: String?, defValue: Boolean): Boolean = backing[key] as? Boolean ?: defValue
            override fun contains(key: String?): Boolean = backing.containsKey(key)
            override fun registerOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener?) {}
            override fun unregisterOnSharedPreferenceChangeListener(l: SharedPreferences.OnSharedPreferenceChangeListener?) {}
            override fun edit(): SharedPreferences.Editor = object : SharedPreferences.Editor {
                private val pendingPut = linkedMapOf<String, Any?>()
                private val pendingRemove = mutableSetOf<String>()
                private var doClear = false
                override fun putString(k: String?, v: String?) = apply { if (k != null) pendingPut[k] = v }
                override fun putStringSet(k: String?, v: MutableSet<String>?) = this
                override fun putInt(k: String?, v: Int) = apply { if (k != null) pendingPut[k] = v }
                override fun putLong(k: String?, v: Long) = apply { if (k != null) pendingPut[k] = v }
                override fun putFloat(k: String?, v: Float) = apply { if (k != null) pendingPut[k] = v }
                override fun putBoolean(k: String?, v: Boolean) = apply { if (k != null) pendingPut[k] = v }
                override fun remove(k: String?) = apply { if (k != null) pendingRemove.add(k) }
                override fun clear() = apply { doClear = true }
                override fun commit(): Boolean { apply(); return true }
                override fun apply() {
                    if (doClear) backing.clear()
                    pendingRemove.forEach { backing.remove(it) }
                    backing.putAll(pendingPut)
                }
            }
        }
        val testCodec = object : EncryptedShieldPrefs.BlobCodec {
            override fun seal(plaintext: ByteArray): ByteArray =
                ByteArray(plaintext.size) { i -> (plaintext[i].toInt() xor 0x5C).toByte() }
            override fun open(sealed: ByteArray): ByteArray =
                ByteArray(sealed.size) { i -> (sealed[i].toInt() xor 0x5C).toByte() }
        }

        val migrated = EncryptedShieldPrefs.loadOrMigrateLocked(fakeSp, testCodec)
        assertTrue(migrated.optBoolean("usb_wipe_when_locked", false))
        assertTrue(migrated.optBoolean("snatch_lock_enabled", false))
        assertTrue(migrated.optBoolean("hard_kill_on_lock", false))
        assertTrue(migrated.optBoolean("auth_bound_pepper_enabled", false))
        assertFalse(migrated.optBoolean("prefer_passphrase_pad", true))
        assertEquals(64, migrated.optInt("vault_slab_mib", 0))
        // Verify ZERO plaintext keys remain in SharedPreferences!
        assertEquals(setOf("k0"), backing.keys)
        // Verify re-loading from k0 decrypts the exact same values!
        val reloaded = EncryptedShieldPrefs.loadOrMigrateLocked(fakeSp, testCodec)
        assertTrue(reloaded.optBoolean("usb_wipe_when_locked", false))
        assertEquals(64, reloaded.optInt("vault_slab_mib", 0))
    }

    @Test
    fun chameleonNotes_legacyDefaultVaultTriggerNormalizesToBrandlessDefault() {
        val legacy = org.shadow.app.security.AppCamouflageManager.legacyNotesTrigger()
        assertEquals(
            org.shadow.app.security.AppCamouflageManager.DEFAULT_NOTES_TRIGGER,
            org.shadow.app.security.AppCamouflageManager.normalizeNotesTriggerForSave(legacy),
        )
        assertEquals(
            "open sesame",
            org.shadow.app.security.AppCamouflageManager.normalizeNotesTriggerForSave("  open sesame  "),
        )
        assertTrue(
            org.shadow.app.security.AppCamouflageManager.matchesNotesTriggerPure(
                rawSecret = org.shadow.app.security.AppCamouflageManager.DEFAULT_NOTES_TRIGGER,
                candidateTitle = "",
                candidateBody = "#open-vault-42",
            )
        )
    }
}
