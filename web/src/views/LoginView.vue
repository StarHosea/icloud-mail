<template>
  <main class="login-page">
    <div class="login-ambient" aria-hidden="true" />
    <div class="login-appearance">
      <LocaleSwitch />
      <ThemeControl />
    </div>
    <div class="login-shell">
      <AppBrand :title="t('common.appName')" :subtitle="t('common.appTagline')" />

      <section
        v-liquid-specular
        v-liquid-lens="{ preset: 'panel', scale: 28, bezel: 20, specular: 0.32 }"
        class="login-panel lg-surface lg-tier-3 lg-sdf-lens lg-sdf-lens--panel lg-conic-rim"
        aria-labelledby="login-title"
      >
        <div class="login-panel__heading">
          <h1 id="login-title">{{ t("login.title") }}</h1>
          <p>{{ t("login.subtitle") }}</p>
        </div>

        <el-alert
          v-if="noticeMessage"
          :title="noticeMessage"
          :type="noticeType"
          show-icon
          :closable="false"
          role="status"
        />

        <RequestAlert
          v-if="loginError"
          :error="loginError"
          closable
          @close="loginError = null"
        />

        <div v-if="initializing" class="login-initializing" aria-live="polite">
          <el-icon class="is-loading" :size="20" aria-hidden="true">
            <Loading />
          </el-icon>
          <span>{{ tt("正在验证登录状态…", "Checking session…") }}</span>
        </div>

        <div v-else-if="!csrfReady" class="login-retry">
          <el-button
            type="primary"
            :icon="Refresh"
            :loading="csrfLoading"
            @click="prepareLogin"
          >
            {{ tt("重新加载登录", "Reload sign-in") }}
          </el-button>
        </div>

        <el-form
          v-else
          ref="formRef"
          :model="form"
          :rules="rules"
          label-position="top"
          :disabled="submitting"
          @submit.prevent="submit"
        >
          <el-form-item :label="t('login.username')" prop="username">
            <el-input
              ref="usernameInput"
              v-model="form.username"
              autocomplete="username"
              maxlength="128"
              :placeholder="t('login.usernamePlaceholder')"
              :prefix-icon="User"
            />
          </el-form-item>
          <el-form-item :label="t('login.password')" prop="password">
            <el-input
              v-model="form.password"
              type="password"
              autocomplete="current-password"
              :placeholder="t('login.passwordPlaceholder')"
              :prefix-icon="Lock"
              show-password
            />
          </el-form-item>
          <el-button
            class="login-submit"
            native-type="submit"
            type="primary"
            :loading="submitting"
          >
            {{ submitting ? t("login.submitting") : t("login.submit") }}
          </el-button>
        </el-form>
      </section>

    </div>

  </main>
</template>

<script setup>
import { Loading, Lock, Refresh, User } from "@element-plus/icons-vue";
import { ElMessage } from "element-plus";
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref } from "vue";
import { useRoute, useRouter } from "vue-router";

import AppBrand from "../components/AppBrand.vue";
import LocaleSwitch from "../components/LocaleSwitch.vue";
import ThemeControl from "../components/ThemeControl.vue";
import RequestAlert from "../components/RequestAlert.vue";
import { useI18n } from "../i18n/index.js";
import { useAuth } from "../stores/auth.js";
import { createActionLock } from "../utils/asyncState.js";
import { copyText } from "../utils/clipboard.js";
import {
  loginNoticeMessage,
  loginNoticeRequiresExplicitLogin,
  loginNoticeType,
} from "../utils/authFlow.js";
import {
  cancelTransitionSplash,
  getActiveTransitionSplash,
  notifyLoginReadyForSplash,
  triggerLoginTransitionSplash,
} from "../utils/splashPreference.js";

defineOptions({ name: "LoginView" });

const route = useRoute();
const router = useRouter();
const auth = useAuth();
const { locale, t, tt } = useI18n();
const formRef = ref(null);
const usernameInput = ref(null);
const initializing = ref(true);
const csrfLoading = ref(false);
const csrfReady = ref(false);
const submitting = ref(false);
const loginError = ref(null);
const sessionCheckFailed = ref(false);
const noticeDismissed = ref(false);
const submitLock = createActionLock();

const form = reactive({ username: "", password: "" });
const rules = computed(() => ({
  username: [{ required: true, message: tt("请输入用户名", "Username is required"), trigger: "blur" }],
  password: [{ required: true, message: tt("请输入密码", "Password is required"), trigger: "blur" }],
}));

const noticeMessage = computed(() => {
  void locale.value;
  return loginNoticeMessage({
    notice: String(route.query.notice || ""),
    sessionCheckFailed: sessionCheckFailed.value,
    dismissed: noticeDismissed.value,
  });
});

const noticeType = computed(() =>
  loginNoticeType(String(route.query.notice || "")),
);

function redirectTarget() {
  const target = String(route.query.redirect || "").trim();
  if (
    target.startsWith("/") &&
    !target.startsWith("/login") &&
    !target.startsWith("//") &&
    !target.includes("\\")
  ) {
    return target;
  }
  return { name: "cockpit" };
}

async function prepareLogin() {
  if (csrfLoading.value) return;
  csrfLoading.value = true;
  loginError.value = null;
  csrfReady.value = false;
  try {
    await auth.prepareLogin();
    csrfReady.value = true;
    await nextTick();
    usernameInput.value?.focus();
  } catch (error) {
    loginError.value = error;
  } finally {
    csrfLoading.value = false;
  }
}

async function initialize() {
  const notice = String(route.query.notice || "");
  if (loginNoticeRequiresExplicitLogin(notice)) {
    auth.clearSession({ checked: false });
  } else {
    try {
      if (await auth.ensureSession()) {
        const redirectSplash = triggerLoginTransitionSplash({ username: auth.state.username || "" });
        try {
          await router.replace(redirectTarget());
        } catch (navError) {
          cancelTransitionSplash("redirect-failed", { token: redirectSplash?.token });
          throw navError;
        }
        return;
      }
    } catch {
      sessionCheckFailed.value = true;
    }
  }

  await prepareLogin();
  initializing.value = false;
}


async function submit() {
  if (!submitLock.acquire()) return;
  submitting.value = true;
  let shouldClearPassword = true;
  let splashToken = 0;
  try {
    loginError.value = null;
    const valid = await formRef.value?.validate().catch(() => false);
    if (!valid) {
      shouldClearPassword = false;
      return;
    }

    noticeDismissed.value = true;
    const username = form.username.trim();
    const password = form.password;
    try {
      await auth.login(username, password);
    } catch (firstError) {
      if (firstError?.code !== "CSRF_INVALID") {
        throw firstError;
      }
      csrfReady.value = false;
      await auth.prepareLogin();
      csrfReady.value = true;
      await auth.login(username, password);
    }
    splashToken = triggerLoginTransitionSplash({ username })?.token || 0;
    try {
      await router.replace(redirectTarget());
    } catch (navError) {
      if (splashToken) {
        cancelTransitionSplash("login-failed", { token: splashToken });
        splashToken = 0;
      }
      throw navError;
    }
  } catch (error) {
    if (splashToken) {
      cancelTransitionSplash("login-failed", { token: splashToken });
      splashToken = 0;
    }
    formRef.value?.clearValidate("password");
    loginError.value = error;
    if (error?.code === "CSRF_INVALID") {
      shouldClearPassword = false;
      csrfReady.value = false;
      try {
        await auth.prepareLogin();
        csrfReady.value = true;
      } catch (refreshError) {
        loginError.value = refreshError;
      }
    }
  } finally {
    if (shouldClearPassword) {
      form.password = "";
    }
    submitting.value = false;
    submitLock.release();
  }
}

let csrfRefreshTimer = null;
let loginReadyRaf = 0;
let loginReadyRaf2 = 0;
let lastCsrfPreparedAt = Date.now();

async function silentRefreshLoginCsrf() {
  if (submitting.value || csrfLoading.value || initializing.value) return;
  try {
    await auth.prepareLogin();
    csrfReady.value = true;
    lastCsrfPreparedAt = Date.now();
  } catch {
    // Silent background refresh; next submit will re-prepare if needed.
  }
}

function handleVisibilityChange() {
  if (typeof document !== "undefined" && document.visibilityState === "visible") {
    if (Date.now() - lastCsrfPreparedAt > 180_000) {
      silentRefreshLoginCsrf();
    }
  }
}

onMounted(() => {
  const pendingLogoutSplash = getActiveTransitionSplash();
  const readyToken = pendingLogoutSplash?.mode === "logout" ? pendingLogoutSplash.token : 0;
  const readyDetail = readyToken ? { token: readyToken } : {};
  if (typeof window !== "undefined" && typeof window.requestAnimationFrame === "function") {
    loginReadyRaf = window.requestAnimationFrame(() => {
      loginReadyRaf = 0;
      loginReadyRaf2 = window.requestAnimationFrame(() => {
        loginReadyRaf2 = 0;
        notifyLoginReadyForSplash(readyDetail);
      });
    });
  } else {
    void nextTick(() => notifyLoginReadyForSplash(readyDetail));
  }
  initialize().finally(() => {
    lastCsrfPreparedAt = Date.now();
  });

  csrfRefreshTimer = setInterval(silentRefreshLoginCsrf, 420_000);
  if (typeof document !== "undefined") {
    document.addEventListener("visibilitychange", handleVisibilityChange);
  }
});

onBeforeUnmount(() => {
  if (typeof window !== "undefined" && typeof window.cancelAnimationFrame === "function") {
    if (loginReadyRaf) {
      window.cancelAnimationFrame(loginReadyRaf);
      loginReadyRaf = 0;
    }
    if (loginReadyRaf2) {
      window.cancelAnimationFrame(loginReadyRaf2);
      loginReadyRaf2 = 0;
    }
  }
  if (csrfRefreshTimer) {
    clearInterval(csrfRefreshTimer);
    csrfRefreshTimer = null;
  }
  if (typeof document !== "undefined") {
    document.removeEventListener("visibilitychange", handleVisibilityChange);
  }
});
</script>

<style scoped>
.login-page {
  position: relative;
  display: flex;
  flex-direction: column;
  align-items: center;
  justify-content: center;
  width: 100%;
  min-width: 100%;
  max-width: 100%;
  box-sizing: border-box;
}

.login-appearance {
  display: inline-flex;
  align-items: center;
  gap: 8px;
}

.login-ambient {
  display: none !important;
  background: none !important;
}

.login-shell {
  width: min(420px, 100%);
  max-width: min(420px, 100%);
  min-width: 0;
  margin-inline: auto;
}

.login-panel {
  width: 100%;
  max-width: 100%;
  min-width: 0;
  padding: 24px;
  border-radius: 20px;
}

.login-panel :deep(.el-input__wrapper) {
  min-height: 42px;
  padding: 2px 12px;
  border-radius: 10px;
  background: var(--lg-input-glass-bg);
  box-shadow: 0 0 0 1px var(--lg-input-glass-rim) inset, var(--lg-input-glass-shadow);
}

.login-panel :deep(.el-input__wrapper:hover) {
  background: var(--lg-input-glass-hover-bg);
  box-shadow: 0 0 0 1px var(--lg-input-glass-hover-rim) inset, var(--lg-input-glass-shadow);
}

.login-panel :deep(.el-input__wrapper.is-focus),
.login-panel :deep(.el-input__wrapper:focus-within) {
  background: var(--lg-input-glass-focus-bg);
  box-shadow: 0 0 0 1.5px var(--lg-input-glass-focus-rim) inset, var(--lg-input-glass-focus-shadow);
}

.login-submit {
  border-radius: 10px;
}

@media (max-width: 480px) {
  .login-page {
    padding: 56px 14px 20px;
  }

  .login-appearance {
    right: 14px;
    top: 12px;
  }

  .login-panel {
    gap: 18px;
    padding: 20px 18px;
    border-radius: 20px;
  }

  .login-panel__heading h1 {
    font-size: 22px;
  }
}
</style>
