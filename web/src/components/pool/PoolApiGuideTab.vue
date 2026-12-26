<template>
  <div class="pool-api-stack">
    <PoolIntentStatsCard />

    <div class="pool-api lg-crystal-panel lg-conic-rim">
      <h3>{{ t("poolSec.apiGuide.step1Title") }}</h3>
      <p>{{ t("poolSec.apiGuide.step1Desc") }}</p>
      <pre class="lg-crystal-subrow">{{ claimExample }}</pre>

      <h3>{{ t("poolSec.apiGuide.step2Title") }}</h3>
      <pre class="lg-crystal-subrow">{{ codeExample }}</pre>
      <p>{{ t("poolSec.apiGuide.step2Desc") }}</p>

      <h3>{{ t("poolSec.apiGuide.step3Title") }}</h3>
      <pre class="lg-crystal-subrow">{{ t("poolSec.apiGuide.step3Pre") }}</pre>
      <p>{{ t("poolSec.apiGuide.step3Desc") }}</p>

      <h3>{{ t("poolSec.apiGuide.step4Title") }}</h3>
      <pre class="lg-crystal-subrow">GET /api/v1/otp
Authorization: Bearer MAILBOX_API_KEY

POST /oauth2/v2.0/token
Content-Type: application/x-www-form-urlencoded
grant_type=refresh_token&amp;client_id=CLIENT_ID&amp;refresh_token=REFRESH_TOKEN</pre>
      <p>{{ t("poolSec.apiGuide.step4Desc") }}</p>
    </div>
  </div>
</template>

<script setup>
import { computed } from "vue";
import { useI18n } from "../../i18n/index.js";
import { buildClaimExample, buildCodeExample } from "../../composables/pool/usePoolHelpers.js";
import PoolIntentStatsCard from "./PoolIntentStatsCard.vue";

const { t } = useI18n();
const claimExample = computed(() => buildClaimExample(location.origin));
const codeExample = computed(() => buildCodeExample(location.origin));
</script>

<style scoped>
.pool-api-stack {
  max-width: 960px;
  display: flex;
  flex-direction: column;
  gap: 16px;
}
.pool-api {
  padding: 20px 24px;
  border-radius: var(--lg-radius-md, 16px);
  line-height: 1.8;
}
.pool-api h3 {
  margin: 24px 0 8px;
}
.pool-api h3:first-child {
  margin-top: 0;
}
.pool-api pre {
  padding: 18px;
  border-radius: 12px;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  font-size: 13px;
}
</style>
