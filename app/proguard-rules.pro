# Keep JNI bridge entry points and callbacks invoked from native C++
-keep class com.netpulse.guard.engine.NativeEngine {
    public native <methods>;
    public static <fields>;
}

-keep class com.netpulse.guard.service.NetPulseVpnService {
    public <init>();
    public boolean protectSocket(int);
    public int lookupOwnerUid(int, int, int, int, long, long, long, long);
}

# Keep Android entry-point components declared in AndroidManifest.xml
-keep class com.netpulse.guard.service.NetPulseTileService {
    public <init>();
}

-keep class com.netpulse.guard.service.BootReceiver {
    public <init>();
}

-keep class com.netpulse.guard.service.RepairActionReceiver {
    public <init>();
}

-keep class com.netpulse.guard.MainActivity {
    public <init>();
}

# Keep line numbers stripped down slightly for smaller APK while preserving basic stack info
-renamesourcefileattribute SourceFile
-keepattributes SourceFile,LineNumberTable
-assumenosideeffects class android.util.Log {
    public static int d(...);
    public static int v(...);
}
