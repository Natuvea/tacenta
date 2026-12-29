# For an app that shrinks its code (R8). The SDK's Kotlin calls its native
# library through JNA, which finds classes, methods and fields by name while
# the app runs. R8 cannot see that, so it would rename or remove them.
-keep class com.sun.jna.** { *; }
-keep class uniffi.tacenta_ffi.** extends com.sun.jna.** { *; }
-keep class uniffi.tacenta_ffi.** implements com.sun.jna.** { *; }
# JNA reads the order of a structure's fields from an annotation.
-keepattributes RuntimeVisibleAnnotations
# JNA's desktop windows, which Android does not have.
-dontwarn java.awt.**
