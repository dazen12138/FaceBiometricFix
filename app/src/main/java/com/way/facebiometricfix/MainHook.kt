package com.way.facebiometricfix

import android.util.Log
import io.github.libxposed.api.XposedInterface
import io.github.libxposed.api.XposedModule
import io.github.libxposed.api.XposedModuleInterface

class MainHook : XposedModule() {

    private fun logInfo(msg: String) {
        log(Log.INFO, TAG, msg)
    }

    private fun logError(msg: String, tr: Throwable) {
        log(Log.ERROR, TAG, msg, tr)
    }

    private val preAuthContextHooker = XposedInterface.Hooker { chain ->
        val packageName = runCatching { chain.getArg(4) as? String }.getOrNull()
        if (packageName != null && packageName != SYSTEM_UI_PACKAGE) {
            APP_PRE_AUTH_PACKAGE.set(packageName)
        }
        try {
            chain.proceed()
        } finally {
            APP_PRE_AUTH_PACKAGE.remove()
        }
    }

    private val faceStrengthCheckHooker = XposedInterface.Hooker { chain ->
        val packageName = APP_PRE_AUTH_PACKAGE.get()
        val sensorStrength = runCatching { chain.getArg(0) as? Int }.getOrNull() ?: return@Hooker false
        val requestedStrength = runCatching { chain.getArg(1) as? Int }.getOrNull() ?: return@Hooker false
        val appPreAuth = packageName != null && packageName != CODEBOOK_PACKAGE
        val getAuthIds = IN_GET_AUTH_IDS.get() == true
        if ((appPreAuth || getAuthIds) &&
            sensorStrength == OEM_STRENGTH_MASK &&
            (requestedStrength == STRONG_AUTHENTICATORS ||
                requestedStrength == WEAK_AUTHENTICATORS)
        ) {
            return@Hooker true
        }

        // Keep the exact ColorOS implementation for all other paths,
        // especially SystemUI and provider/lockout operations.
        val maskedStrength = sensorStrength and 32767
        if (((requestedStrength.inv()) and maskedStrength) != 0) return@Hooker false
        var candidate = 1
        while (candidate <= requestedStrength) {
            if (candidate == maskedStrength) return@Hooker true
            candidate = (candidate shl 1) or 1
        }
        false
    }

    /**
     * 在 getAuthenticatorIds() 期间放行 4095 人脸强度，并记录系统返回的 SID。
     *
     * 新建 AUTH_BIOMETRIC_STRONG 密钥时，系统用该接口收集所有强生物认证的
     * authenticatorId。ColorOS 人脸上报 4095 会被过滤，导致新密钥只绑定指纹；
     * 这里让 getAuthenticatorIds() 也能看到人脸 SID。
     */
    private val getAuthenticatorIdsHooker = XposedInterface.Hooker { chain ->
        IN_GET_AUTH_IDS.set(true)
        try {
            val raw = chain.proceed() as? LongArray
            val filtered = raw?.filter { it != 0L }?.toLongArray()
            logInfo("getAuthenticatorIds raw=${raw?.contentToString()} filtered=${filtered?.contentToString()}")
            filtered ?: raw
        } finally {
            IN_GET_AUTH_IDS.remove()
        }
    }

    /**
     * BiometricService.isStrongBiometric() 在认证成功后决定是否把 HAL 返回的
     * authToken 交给 AuthSession。ColorOS 人脸传感器上报 4095，常规逻辑会把它
     * 判为 weak，AuthSession 因此丢弃 token，应用侧 CryptoObject 无法解锁。
     *
     * 这里只对普通应用的 BiometricPrompt 会话、且仅有 4095 强度的人脸传感器做
     * 提升，保留手指/系统 UI/口令簿等原有路径。
     */
    private val faceStrongOverrideHooker = XposedInterface.Hooker { chain ->
        val original = chain.proceed() as? Boolean ?: false
        if (original) return@Hooker true

        val sensorId = runCatching { chain.getArg(0) as? Int }.getOrNull()
            ?: return@Hooker false
        val service = chain.getThisObject() ?: return@Hooker false

        val promote = runCatching {
            val session = readField(service, "mAuthSession") ?: return@runCatching false
            val packageName = readField(session, "mOpPackageName") as? String
            if (packageName == SYSTEM_UI_PACKAGE || packageName == CODEBOOK_PACKAGE) {
                return@runCatching false
            }

            val sensors = readField(service, "mSensors") as? List<*>
                ?: return@runCatching false
            val sensor = sensors.firstOrNull { candidate ->
                readField(candidate, "id") == sensorId
            } ?: return@runCatching false

            val modality = readField(sensor, "modality") as? Int
            val strength = readField(sensor, "oemStrength") as? Int
            modality == FACE_MODALITY && strength == OEM_STRENGTH_MASK
        }.getOrDefault(false)

        if (promote) {
            logInfo("Promoting face authToken to strong (sensor=$sensorId)")
        }
        promote
    }

    override fun onSystemServerStarting(param: XposedModuleInterface.SystemServerStartingParam) {
        logInfo("hooking biometrics in system_server ...")
        installHooks(param.classLoader)
    }

    override fun onHotReloading(param: XposedModuleInterface.HotReloadingParam): Boolean {
        APP_PRE_AUTH_PACKAGE.remove()
        IN_GET_AUTH_IDS.remove()
        logInfo("Hot reloading biometrics hooks in system_server ...")
        return true
    }

    override fun onHotReloaded(param: XposedModuleInterface.HotReloadedParam) {
        var replacedPreAuth = false
        var replacedStrength = false
        var replacedStrong = false
        var replacedGetAuthIds = false
        var targetClassLoader: ClassLoader? = null

        for (oldHandle in param.oldHookHandles) {
            if (targetClassLoader == null) {
                targetClassLoader = oldHandle.executable.declaringClass.classLoader
            }
            when (oldHandle.id) {
                HOOK_ID_PRE_AUTH_CONTEXT -> {
                    runCatching {
                        oldHandle.replaceHook(preAuthContextHooker)
                        replacedPreAuth = true
                        logInfo("OK: hot-replaced PreAuthInfo app context hook")
                    }.onFailure {
                        logError("FAIL hot-replace PreAuthInfo hook", it)
                        runCatching { oldHandle.unhook() }
                    }
                }
                HOOK_ID_FACE_STRENGTH_CHECK -> {
                    runCatching {
                        oldHandle.replaceHook(faceStrengthCheckHooker)
                        replacedStrength = true
                        logInfo("OK: hot-replaced app-only 4095 strength check")
                    }.onFailure {
                        logError("FAIL hot-replace strength hook", it)
                        runCatching { oldHandle.unhook() }
                    }
                }
                HOOK_ID_FACE_STRONG_OVERRIDE -> {
                    runCatching {
                        oldHandle.replaceHook(faceStrongOverrideHooker)
                        replacedStrong = true
                        logInfo("OK: hot-replaced face authToken strong override")
                    }.onFailure {
                        logError("FAIL hot-replace face strong override hook", it)
                        runCatching { oldHandle.unhook() }
                    }
                }
                HOOK_ID_GET_AUTHENTICATOR_IDS -> {
                    runCatching {
                        oldHandle.replaceHook(getAuthenticatorIdsHooker)
                        replacedGetAuthIds = true
                        logInfo("OK: hot-replaced getAuthenticatorIds hook")
                    }.onFailure {
                        logError("FAIL hot-replace getAuthenticatorIds hook", it)
                        runCatching { oldHandle.unhook() }
                    }
                }
                else -> {
                    runCatching { oldHandle.unhook() }
                        .onFailure { logError("FAIL unhook old handle ${oldHandle.id}", it) }
                }
            }
        }

        if (!replacedPreAuth || !replacedStrength || !replacedStrong || !replacedGetAuthIds) {
            val classLoader = targetClassLoader ?: Thread.currentThread().contextClassLoader
            if (classLoader != null) {
                if (!replacedPreAuth) hookAppPreAuthContext(classLoader)
                if (!replacedStrength) hookAppFaceStrengthCheck(classLoader)
                if (!replacedStrong) hookAppFaceStrongOverride(classLoader)
                if (!replacedGetAuthIds) hookGetAuthenticatorIds(classLoader)
            } else {
                log(Log.WARN, TAG, "Hot reload fallback skipped: system_server ClassLoader unavailable")
            }
        }
    }

    private fun installHooks(classLoader: ClassLoader) {
        hookAppPreAuthContext(classLoader)
        hookAppFaceStrengthCheck(classLoader)
        hookAppFaceStrongOverride(classLoader)
        hookGetAuthenticatorIds(classLoader)
    }

    /**
     * 在 PreAuthInfo 计算普通应用资格期间记录 opPackageName。
     *
     * isAtLeastStrength() 在 system_server 内部执行时无法可靠取得原始调用者 UID，
     * 所以必须从 PreAuthInfo 的参数传递调用上下文。
     */
    private fun hookAppPreAuthContext(classLoader: ClassLoader) {
        runCatching {
            val preAuthInfoClass = Class.forName(
                "com.android.server.biometrics.PreAuthInfo",
                false,
                classLoader
            )
            val method = preAuthInfoClass.getDeclaredMethod(
                "getStatusForBiometricAuthenticator",
                Class.forName("android.app.admin.DevicePolicyManager", false, classLoader),
                Class.forName("com.android.server.biometrics.BiometricService\$SettingObserver", false, classLoader),
                Class.forName("com.android.server.biometrics.BiometricSensor", false, classLoader),
                Int::class.javaPrimitiveType,
                String::class.java,
                Boolean::class.javaPrimitiveType,
                Int::class.javaPrimitiveType,
                java.util.List::class.java,
                Boolean::class.javaPrimitiveType,
                Class.forName("com.android.server.biometrics.BiometricCameraManager", false, classLoader)
            ).apply { isAccessible = true }

            hook(method)
                .setId(HOOK_ID_PRE_AUTH_CONTEXT)
                .intercept(preAuthContextHooker)
            logInfo("OK: PreAuthInfo app context hook")
        }.onFailure { logError("FAIL PreAuthInfo context hook", it) }
    }

    /** 仅在普通 App 的预检查调用链中放行 4095 人脸强度。 */
    private fun hookAppFaceStrengthCheck(classLoader: ClassLoader) {
        runCatching {
            val utilsClass = Class.forName(
                "com.android.server.biometrics.Utils",
                false,
                classLoader
            )
            val method = utilsClass.getDeclaredMethod(
                "isAtLeastStrength",
                Int::class.javaPrimitiveType,
                Int::class.javaPrimitiveType
            ).apply { isAccessible = true }

            hook(method)
                .setId(HOOK_ID_FACE_STRENGTH_CHECK)
                .intercept(faceStrengthCheckHooker)
            logInfo("OK: app-only 4095 strength check")
        }.onFailure { logError("FAIL app strength hook", it) }
    }

    /** 让普通应用的人脸认证通过 isStrongBiometric 检查并保留 authToken。 */
    private fun hookAppFaceStrongOverride(classLoader: ClassLoader) {
        runCatching {
            val serviceClass = Class.forName(
                "com.android.server.biometrics.BiometricService",
                false,
                classLoader
            )
            val method = serviceClass.getDeclaredMethod(
                "isStrongBiometric",
                Int::class.javaPrimitiveType
            ).apply { isAccessible = true }

            hook(method)
                .setId(HOOK_ID_FACE_STRONG_OVERRIDE)
                .intercept(faceStrongOverrideHooker)
            logInfo("OK: face authToken strong override hook")
        }.onFailure { logError("FAIL face strong override hook", it) }
    }

    /** 让系统把 4095 人脸 SID 纳入 getAuthenticatorIds()，供新密钥生成使用。 */
    private fun hookGetAuthenticatorIds(classLoader: ClassLoader) {
        runCatching {
            val wrapperClass = Class.forName(
                "com.android.server.biometrics.BiometricService\$BiometricServiceWrapper",
                false,
                classLoader
            )
            val method = wrapperClass.declaredMethods.firstOrNull {
                it.name == "getAuthenticatorIds" && it.parameterCount == 1
            } ?: throw NoSuchMethodException("BiometricServiceWrapper#getAuthenticatorIds not found")
            method.isAccessible = true

            hook(method)
                .setId(HOOK_ID_GET_AUTHENTICATOR_IDS)
                .intercept(getAuthenticatorIdsHooker)
            logInfo("OK: getAuthenticatorIds hook")
        }.onFailure { logError("FAIL getAuthenticatorIds hook", it) }
    }

    private fun readField(target: Any?, name: String): Any? {
        if (target == null) return null
        var clazz: Class<*>? = target.javaClass
        while (clazz != null) {
            runCatching {
                val field = clazz.getDeclaredField(name).apply { isAccessible = true }
                return field.get(target)
            }
            clazz = clazz.superclass
        }
        return null
    }

    companion object {
        private const val TAG = "FaceBiometricFix"

        private const val HOOK_ID_PRE_AUTH_CONTEXT = "hook_pre_auth_context"
        private const val HOOK_ID_FACE_STRENGTH_CHECK = "hook_face_strength_check"
        private const val HOOK_ID_FACE_STRONG_OVERRIDE = "hook_face_strong_override"
        private const val HOOK_ID_GET_AUTHENTICATOR_IDS = "hook_get_authenticator_ids"

        /** 厂商私有强度掩码（人脸传感器上报值） */
        private const val OEM_STRENGTH_MASK = 4095
        private const val STRONG_AUTHENTICATORS = 15
        private const val WEAK_AUTHENTICATORS = 255
        private val APP_PRE_AUTH_PACKAGE = ThreadLocal<String>()
        private val IN_GET_AUTH_IDS = ThreadLocal<Boolean>()

        private const val STATUS_OK = 1
        private const val STATUS_INSUFFICIENT_STRENGTH = 4
        private const val FACE_MODALITY = 8
        private const val SYSTEM_UI_PACKAGE = "com.android.systemui"
        private const val CODEBOOK_PACKAGE = "com.coloros.codebook"
    }
}
