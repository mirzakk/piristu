# Chameleon Zero-Brand R8 Hardening Rules (`chameleonCalc`, `chameleonNotes`)
# Repackages ALL internal Kotlin/Java packages into flat `a.*` namespace, strips source file
# metadata and all Android Log calls, and preserves ONLY the 7 neutral `com.localtools.core.*`
# entrypoints (ZERO `org.shadow.*` or `piristu` names survive in DEX or Manifest!).

-repackageclasses 'a'
-allowaccessmodification
-mergeinterfacesaggressively
-renamesourcefileattribute SourceFile

-keep class com.localtools.core.CoreEngine {
    *;
}
-keepclassmembers class com.localtools.core.CoreEngine {
    native <methods>;
}
-keep class com.localtools.core.MediaWorker {
    *;
}
-keepclassmembers class com.localtools.core.MediaWorker {
    native <methods>;
}
-keep public class com.localtools.core.LocalApp
-keep public class com.localtools.core.MainHostActivity
-keep public class com.localtools.core.SyncWorkerService
-keep public class com.localtools.core.MediaSanitizerService
-keep public class com.localtools.core.NfcApduService

-keep class java.lang.Runnable {
    public abstract void run();
}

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
-assumenosideeffects class kotlin.jvm.internal.Intrinsics {
    public static void checkNotNullParameter(java.lang.Object, java.lang.String);
    public static void checkNotNullExpressionValue(java.lang.Object, java.lang.String);
    public static void checkParameterIsNotNull(java.lang.Object, java.lang.String);
    public static void checkExpressionValueIsNotNull(java.lang.Object, java.lang.String);
}
