// MCHook - Zygisk module (v1.3, low-footprint)
// 目标: 中国移动 (com.greenpoint.android.mc10086.activity)
//
// 背景 (逆向结论):
//   壳 SecNeo 的环境检测链是:
//     com.a.b.c.DeviceEnvironmentCheck.getCheckResult(key)
//       -> 反射 Class.forName("com.secneo.apkwrapper.H")
//       -> H.gha(key)            // public static native, 实现在 libDexHelper.so
//       -> 返回 int, 非 0 即有风险
//       -> DECMsgDialog 弹 "应用多开提醒", 3 秒后退出
//   key 取值: emu / appmo / root / frida / hook / xposed / proxy / mitm / usb / signature ...
//   XSpace(999) 与真实第二用户都在 appmo 上命中 -> 判据是 "当前用户 != 0".
//
// v1.3:
//   1. 非目标进程: 标记 DLCLOSE_MODULE_LIBRARY, postSpecialize 后由框架把本模块
//      .so 从内存卸载, 避免被其它加固壳(电信/翼支付等)扫到注入库;
//   2. 目标判定以 zygote 传入的 nice_name 为准; 双开/虚拟空间里 /proc/self/cmdline
//      可能是宿主进程名, 因此 cmdline 只作旁证, 二者任一匹配即视为目标, 不再用
//      cmdline 做硬性拒绝门槛;
//   3. 全程不加载任何 Xposed 类, 规避壳的 de.robv.android.xposed 注入检测。

#include <jni.h>
#include <android/log.h>
#include <unistd.h>
#include <string.h>
#include <errno.h>
#include <sys/mman.h>
#include <sys/types.h>
#include <stdint.h>
#include <stdio.h>

#include "zygisk.hpp"

#define LOG_TAG "MCHook"
#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, LOG_TAG, __VA_ARGS__)
#define LOGE(...) __android_log_print(ANDROID_LOG_ERROR, LOG_TAG, __VA_ARGS__)

using zygisk::Api;
using zygisk::AppSpecializeArgs;
using zygisk::ServerSpecializeArgs;

static const char *TARGET_PKG = "com.greenpoint.android.mc10086.activity";
static const char *H_CLASS    = "com.secneo.apkwrapper.H";

static JavaVM *g_vm       = nullptr;

// 壳注册的原始 gha 实现
static void *g_origGha = nullptr;
// JNI 函数表里原始的 RegisterNatives
static jint (*g_origRegisterNatives)(JNIEnv *, jclass, const JNINativeMethod *, jint) = nullptr;
static volatile bool g_installed = false;

// 替换后的 gha: "appmo" 直接放行, 其他 key 转发原实现
static jint my_gha(JNIEnv *env, jclass clz, jstring key) {
    if (key != nullptr) {
        const char *k = env->GetStringUTFChars(key, nullptr);
        if (k != nullptr) {
            bool isAppmo = (strcmp(k, "appmo") == 0);
            env->ReleaseStringUTFChars(key, k);
            if (isAppmo) {
                LOGI("gha(appmo) -> 0 forced");
                return 0;
            }
        }
    }
    if (g_origGha != nullptr) {
        return ((jint (*)(JNIEnv *, jclass, jstring)) g_origGha)(env, clz, key);
    }
    return 0;
}

// 取 jclass 对应的类名, 失败返回 false
static bool classNameIs(JNIEnv *env, jclass clazz, const char *want) {
    bool hit = false;
    jclass clsClass = env->FindClass("java/lang/Class");
    if (clsClass == nullptr) { env->ExceptionClear(); return false; }
    jmethodID mGetName = env->GetMethodID(clsClass, "getName", "()Ljava/lang/String;");
    if (mGetName == nullptr) { env->ExceptionClear(); return false; }

    jstring jn = (jstring) env->CallObjectMethod(clazz, mGetName);
    if (env->ExceptionCheck()) { env->ExceptionClear(); return false; }
    if (jn != nullptr) {
        const char *nm = env->GetStringUTFChars(jn, nullptr);
        if (nm != nullptr) {
            hit = (strcmp(nm, want) == 0);
            env->ReleaseStringUTFChars(jn, nm);
        }
    }
    return hit;
}

// 我们的 RegisterNatives: 壳注册 H.gha 时把 fnPtr 换成 my_gha
static jint my_RegisterNatives(JNIEnv *env, jclass clazz,
                               const JNINativeMethod *methods, jint n) {
    if (clazz != nullptr && methods != nullptr && n > 0) {
        bool hasGha = false;
        for (jint i = 0; i < n; i++) {
            if (methods[i].name != nullptr && strcmp(methods[i].name, "gha") == 0) {
                hasGha = true;
                break;
            }
        }
        if (hasGha && classNameIs(env, clazz, H_CLASS)) {
            JNINativeMethod *m = const_cast<JNINativeMethod *>(methods);
            for (jint i = 0; i < n; i++) {
                if (m[i].name != nullptr && strcmp(m[i].name, "gha") == 0) {
                    if (g_origGha == nullptr) g_origGha = m[i].fnPtr;
                    m[i].fnPtr = (void *) my_gha;
                    LOGI("intercepted register of H.gha, orig=%p", g_origGha);
                }
            }
        }
    }
    return g_origRegisterNatives(env, clazz, methods, n);
}

// 把 JNIEnv 函数表里的 RegisterNatives 换成自己的
static bool installHook(JNIEnv *env) {
    if (g_installed) return true;
    if (env == nullptr || env->functions == nullptr) return false;

    JNINativeInterface *funcs = const_cast<JNINativeInterface *>(env->functions);

    long pg = sysconf(_SC_PAGESIZE);
    if (pg <= 0) pg = 4096;
    uintptr_t addr = (uintptr_t) &funcs->RegisterNatives;
    uintptr_t start = addr & ~(uintptr_t) (pg - 1);

    // JNI 函数表在只读段, 需要放开写权限
    if (mprotect((void *) start, (size_t) pg, PROT_READ | PROT_WRITE) != 0) {
        // 跨页时再试一次更大范围
        if (mprotect((void *) start, (size_t) pg * 2, PROT_READ | PROT_WRITE) != 0) {
            LOGE("mprotect failed: %s", strerror(errno));
            return false;
        }
    }

    g_origRegisterNatives = funcs->RegisterNatives;
    funcs->RegisterNatives = my_RegisterNatives;
    g_installed = true;
    LOGI("RegisterNatives hooked, orig=%p", (void *) g_origRegisterNatives);
    return true;
}

// 读 /proc/self/cmdline 第一段(进程名/包名), 仅作旁证
static bool cmdlineIsTarget() {
    char buf[256] = {0};
    FILE *f = fopen("/proc/self/cmdline", "r");
    if (f == nullptr) return false;
    size_t r = fread(buf, 1, sizeof(buf) - 1, f);
    fclose(f);
    if (r == 0) return false;
    buf[r] = 0;

    const size_t tlen = strlen(TARGET_PKG);
    if (strncmp(buf, TARGET_PKG, tlen) != 0) return false;
    char after = buf[tlen];
    return after == 0 || after == ':';
}

static bool niceNameIsTarget(JNIEnv *env, jstring nice_name) {
    if (env == nullptr || nice_name == nullptr) return false;
    const char *nice = env->GetStringUTFChars(nice_name, nullptr);
    if (nice == nullptr) return false;
    bool hit = (strncmp(nice, TARGET_PKG, strlen(TARGET_PKG)) == 0);
    env->ReleaseStringUTFChars(nice_name, nice);
    return hit;
}

class MCHookModule : public zygisk::ModuleBase {
public:
    void onLoad(Api *api, JNIEnv *env) override {
        this->api = api;
        if (env != nullptr) {
            env->GetJavaVM(&g_vm);
        }
    }

    void preAppSpecialize(AppSpecializeArgs *args) override {
        bool envOk = false;
        JNIEnv *env = nullptr;
        if (g_vm != nullptr && g_vm->GetEnv((void **) &env, JNI_VERSION_1_6) == JNI_OK) {
            envOk = true;
            m_isTarget = niceNameIsTarget(env, args->nice_name);
        } else {
            m_isTarget = false;
        }

        // 只有在确定是“非目标”时才申请卸载自身; 拿不准(GetEnv 失败)时不设,
        // 留待 post 阶段再判定, 避免把目标进程误 dlclose。
        if (envOk && !m_isTarget) {
            if (api != nullptr) {
                api->setOption(zygisk::DLCLOSE_MODULE_LIBRARY);
            }
        } else if (m_isTarget) {
            LOGI("target process matched by nice_name");
        }
    }

    void postAppSpecialize(const AppSpecializeArgs *args) override {
        JNIEnv *env = nullptr;
        if (g_vm == nullptr || g_vm->GetEnv((void **) &env, JNI_VERSION_1_6) != JNI_OK) {
            LOGE("postAppSpecialize: no JNIEnv");
            return;
        }

        bool byNice = niceNameIsTarget(env, args->nice_name);
        bool byCmd  = cmdlineIsTarget();
        if (!byNice && !byCmd) {
            // 非目标: 不安装挂钩
            return;
        }
        if (byCmd && !byNice) {
            LOGI("target process matched by cmdline");
        }
        installHook(env);
    }

private:
    Api *api = nullptr;
    bool m_isTarget = false;
};

REGISTER_ZYGISK_MODULE(MCHookModule)
