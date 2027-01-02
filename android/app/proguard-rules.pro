# Piristu (Protocol SHADOW-OMEGA) Android ProGuard / R8 Hardening & JNI Keep Rules
# Keep JNI bridge class and ALL native method signatures (including private!) intact so libshadow_ffi.so resolves 100%.
-keep class org.shadow.app.bridge.ShadowCoreBridge {
    *;
}
-keepclassmembers class org.shadow.app.bridge.ShadowCoreBridge {
    native <methods>;
    *** nativeDispatchJson(...);
    *** nativeUnlockVaultBytes(...);
    *** nativeUnlockVaultWithFido2Bytes(...);
    *** nativeInitializeVaultBytes(...);
    *** nativeInitializeVault3SlotsBytes(...);
    *** nativeSendFileAttachmentBytes(...);
    *** nativeDownloadAttachmentByMessageIdBytes(...);
    *** nativeRegisterHardwareKeyDestructor(...);
}

# Keep CamouflageMode enum names for SharedPreferences valueOf() under R8!
-keep enum org.shadow.app.security.CamouflageMode {
    *;
}

# Keep Runnable callback class invoked from JNI hardware key destructor hook
-keep class java.lang.Runnable {
    public abstract void run();
}

# Strip source file names & debug logs in release builds so zero metadata leaks to stacktraces/logcat
-renamesourcefileattribute SourceFile
-assumenosideeffects class android.util.Log {
    public static *** v(...);
    public static *** d(...);
    public static *** i(...);
    public static *** w(...);
    public static *** e(...);
}
-assumenosideeffects class java.lang.Throwable {
    public void printStackTrace(...);
}

# Keep Android components referenced in AndroidManifest.xml
-keep public class org.shadow.app.ShadowApplication
-keep public class org.shadow.app.MainActivity
-keep public class org.shadow.app.service.MixnetForegroundService
-keep public class org.shadow.app.hardware.ShadowHcePairingService
-keep public class org.shadow.app.security.UsbSecurityBootReceiver
-keep public class com.localtools.core.BootSyncReceiver
-keep public class org.shadow.app.service.IsolatedCdrService {
    *;
}
-keepclassmembers class org.shadow.app.service.IsolatedCdrService {
    native <methods>;
    *** nativeSanitizeMediaFd(...);
}
