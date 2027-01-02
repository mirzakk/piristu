package com.localtools.core

import org.shadow.app.MainActivity
import org.shadow.app.ShadowApplication
import org.shadow.app.hardware.ShadowHcePairingService
import org.shadow.app.security.UsbSecurityBootReceiver
import org.shadow.app.service.IsolatedCdrService
import org.shadow.app.service.MixnetForegroundService
import org.shadow.app.service.MixnetSyncJobService

/**
 * Neutral Android Manifest component entrypoints used by Chameleon stealth flavors
 * (`chameleonCalc`, `chameleonNotes`) so ZERO `org.shadow.*` or `piristu` class names appear
 * in `AndroidManifest.xml` or `classes.dex` after R8 `-repackageclasses 'a'`.
 */
class LocalApp : ShadowApplication()

class MainHostActivity : MainActivity()

class SyncWorkerService : MixnetForegroundService()

class MediaSanitizerService : IsolatedCdrService()

class NfcApduService : ShadowHcePairingService()

class BootSyncReceiver : UsbSecurityBootReceiver()

class SyncJobWorkerService : MixnetSyncJobService()
