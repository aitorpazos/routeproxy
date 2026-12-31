package app.routeproxy

import android.content.Context

internal object Native {
    init { System.loadLibrary("routeproxy_android") }

    fun initialize(context: Context) { requireSuccess(init(context.applicationContext)) }

    // JNI returns a safe public message after '!' or the successful value.
    fun requireSuccess(value: String): String {
        if (value.startsWith("!")) throw NativeFailure(value.drop(1))
        return value
    }

    private external fun init(context: Context): String
    external fun companionName(text: String): String
    external fun externalNetwork(handle: Long)
    external fun validate(text: String): String
    external fun preview(text: String, host: String): String
    external fun addIroh(text: String, id: String, suffix: String, address: String): String
    external fun peerId(directory: String): String
    external fun start(text: String, directory: String, resolver: String, vpn: Boolean): String
    external fun attachTun(fd: Int, synthetic: Boolean): String
    external fun reload(text: String): String
    external fun networkChanged(resolver: String): String
    external fun status(): String
    external fun stop(): String
}

internal class NativeFailure(message: String) : IllegalStateException(message)
