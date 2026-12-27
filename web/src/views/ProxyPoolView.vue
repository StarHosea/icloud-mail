<template>
  <section class="page-stack proxy-pool">
    <div class="lg-surface lg-crystal-panel pool-panel">
      <div class="pool-bar">
        <div>
          <h2>{{ tt("批量导入代理", "Import proxies") }}</h2>
          <p>{{ tt("每个账号独占一条代理。导入后优先为待分配账号补齐代理，已明确选择不使用代理的账号除外。", "Each account gets its own proxy. Imports fill pending assignments and skip accounts set to no proxy.") }}</p>
          <p>{{ tt("导入时自动检测出口 IP 和国家/地区。优先分配与账号同地区的可用代理，匹配不到时使用其他地区。", "Imports check each exit IP and country or region. Accounts get a local proxy first, then a spare from another region.") }}</p>
          <p>{{ tt("每行一个代理，最多 500 行。省略协议时使用所选协议，已写明的协议保持不变。", "One per line, up to 500. The selected protocol applies to entries without a prefix.") }}</p>
        </div>
        <el-select v-model="protocol" style="width: 150px" :aria-label="tt('默认协议', 'Default protocol')">
          <el-option v-for="scheme in ['socks5', 'http', 'https']" :key="scheme" :label="scheme.toUpperCase()" :value="scheme" />
        </el-select>
      </div>
      <el-input v-model="entries" type="textarea" :rows="4" autocomplete="off" :spellcheck="false"
        :disabled="saving" :aria-label="tt('代理列表', 'Proxy list')"
        :placeholder="'user-session-001:password@proxy.example.com:10000\nuser-session-002:password@proxy.example.com:10000'" />
      <div class="pool-bar">
        <p>{{ tt("凭据加密保存。相同网关下的不同会话可分别分配。", "Credentials are encrypted. Separate sessions on one gateway can be assigned independently.") }}</p>
        <el-button type="primary" :disabled="!entries.trim() || checking" :loading="saving" @click="importEntries">{{ tt("导入代理", "Import") }}</el-button>
      </div>
      <el-alert v-if="summary" :title="summary" :type="hasErrors ? 'warning' : 'success'" show-icon @close="summary = ''" />
    </div>
    <div class="lg-surface lg-crystal-panel pool-panel">
      <div class="pool-bar">
        <h2>{{ tt("代理分配", "Assignments") }}</h2>
        <div class="pool-actions">
          <el-button :disabled="!items.length || saving" :loading="checking" type="primary" @click="checkAll">
            {{ checking ? tt("检测中", "Checking") : tt("一键检测", "Check all") }}
          </el-button>
          <el-button :loading="loading && !checking" :disabled="starting" @click="refresh">{{ tt("刷新", "Refresh") }}</el-button>
        </div>
      </div>
      <el-alert v-if="count('pending')" type="warning" show-icon :closable="false">
        <template #title>
          {{ tt("{n} 个账号待分配，连接已暂停。请导入可用代理或修改账号设置。", "{n} accounts paused. Import proxies or edit their settings.", { n: count("pending") }) }}
          <el-button link type="primary" @click="filter = 'pending'; query = ''; page = 1">{{ tt("查看账号", "View accounts") }}</el-button>
        </template>
      </el-alert>
      <div class="pool-check" role="status" aria-live="polite">
        <p v-if="!check.started_at">{{ tt("一键检测会检查全部池内代理的连通性、出口 IP 和国家/地区，跳过停用或受保护的账号。手动代理请在账号设置中检测。", "Check connectivity, exit IP and country or region for all pool proxies except disabled and protected accounts. Test private proxies in account settings.") }}</p>
        <template v-else>
          <div class="pool-bar">
            <strong>{{ checkTitle }}</strong>
            <span v-if="!check.queued">
              {{ tt(`可连接 ${check.online} · 连接失败 ${check.failed} · 跳过 ${check.skipped}`, `Online ${check.online} · Failed ${check.failed} · Skipped ${check.skipped}`) }}
            </span>
          </div>
          <el-progress v-if="check.running" :percentage="percent" :indeterminate="check.queued" :show-text="false" />
          <p v-if="check.no_country">{{ tt("有 {n} 条可用代理未识别出国家/地区，分配时排在最后。", "{n} reachable proxies have unknown locations and will be used last.", { n: check.no_country }) }}</p>
          <p v-if="check.no_ip">{{ tt(`其中 ${check.no_ip} 条可连接，但未获取到出口 IP。`, `Exit IP unavailable for ${check.no_ip} reachable proxies.`) }}</p>
        </template>
      </div>
      <div class="pool-bar">
        <el-radio-group v-model="filter" size="small" @change="page = 1">
          <el-radio-button v-for="[key,label] in filters" :key="key" :value="key">{{ label }} {{ count(key) }}</el-radio-button>
        </el-radio-group>
        <el-input v-model="query" clearable style="max-width:260px" :placeholder="tt('搜索账号、代理、IP 或地区', 'Account, proxy, IP or region')" @input="page = 1" />
      </div>
      <el-alert v-if="error" :title="error" type="error" show-icon @close="error = ''" />
      <el-table :data="visible.slice((page-1)*25,page*25)" :empty-text="tt('没有符合条件的代理', 'No matching proxies')">
        <el-table-column :label="tt('来源', 'Source')" width="110">
          <template #default="{row}">
            <el-tag v-if="row.mode" :type="row.mode === 'pending' ? 'warning' : 'info'" size="small">{{ modeLabel(row.mode) }}</el-tag>
            <span v-else>#{{ row.id }}</span>
          </template>
        </el-table-column>
        <el-table-column prop="address" :label="tt('代理网关', 'Gateway')" min-width="220" show-overflow-tooltip />
        <el-table-column :label="tt('关联账号', 'Account')" min-width="174" show-overflow-tooltip>
          <template #default="{row}">
            <router-link v-if="row.account_id" :to="{name: 'account-detail', params: {id: row.account_id}}">{{ row.account }}</router-link>
            <span v-else>{{ tt("未分配", "Unassigned") }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="tt('国家/地区', 'Country / Region')" min-width="132">
          <template #default="{row}">
            <span v-if="row.country">{{ countryName(row) }}<template v-if="countryName(row) !== row.country"> · {{ row.country }}</template></span>
            <span v-else-if="row.pending_check">{{ tt("待检测", "Pending") }}</span>
            <span v-else>{{ row.exit_checked_at || row.mode === 'manual' ? tt("未知", "Unknown") : "—" }}</span>
          </template>
        </el-table-column>
        <el-table-column :label="tt('出口 IP', 'Exit IP')" min-width="150">
          <template #default="{row}">
            {{ row.exit_ip || (row.exit_checked_at && !row.failures ? tt("未获取", "Unavailable") : "—") }}
            <small v-if="row.exit_checked_at && row.exit_ip">{{ new Date(row.exit_checked_at).toLocaleString() }}</small>
          </template>
        </el-table-column>
        <el-table-column :label="tt('连通性', 'Connection')" min-width="122">
          <template #default="{row}">
            <span v-if="row.mode">—</span>
            <el-tag v-else-if="row.pending_check" type="info">{{ tt("待检测", "Pending") }}</el-tag>
            <el-tag v-else :type="row.failures ? 'danger' : row.checked_at ? 'success' : 'info'">{{ connection(row) }}</el-tag>
            <small v-if="row.checked_at">{{ new Date(row.checked_at).toLocaleTimeString() }}</small>
          </template>
        </el-table-column>
        <el-table-column :label="tt('风控状态', 'Risk status')" min-width="160">
          <template #default="{row}">
            <el-tag v-if="ipConflict(row)" type="warning">{{ tt("出口 IP 重复", "Shared exit IP") }}</el-tag>
            <span v-else-if="row.mode">—</span>
            <el-tag v-else :type="flagged(row) ? 'warning' : 'info'">{{ riskLabel(row) }}</el-tag>
            <small v-if="row.until">{{ tt('至', 'Until') }} {{ new Date(row.until).toLocaleString() }}</small>
          </template>
        </el-table-column>
        <el-table-column :label="tt('操作', 'Actions')" width="85">
          <template #default="{row}">
            <router-link v-if="row.mode" :to="{ name: 'account-edit', params: {id: row.account_id}, query: {focus: 'proxy'} }">{{ tt("设置", "Edit") }}</router-link>
            <el-button v-else link type="danger" :disabled="saving || checking" @click="remove(row)">{{ tt("移除", "Remove") }}</el-button></template>
        </el-table-column>
      </el-table>
      <el-pagination v-if="visible.length > 25" v-model:current-page="page" :page-size="25" :total="visible.length" layout="prev, pager, next" />
      <p>{{ tt("使用代理时连接失败或移除已分配代理时，系统会先验证空闲代理，再自动切换。没有可用代理时保留原配置。账号锁定、限流或风控暂停不会触发切换。", "When a connection fails or you remove an assigned proxy, the system verifies a spare before switching. Without a spare the original assignment remains. Account locks, rate limits and risk holds do not trigger a switch.") }}</p>
    </div>
  </section>
</template>
<script setup>
import { computed, ref, onMounted, onUnmounted } from "vue";
import { ElMessageBox } from "element-plus";
import { apiRequest } from "../api/client.js";
import { useAuth } from "../stores/auth.js";
import { formatAccountRegionBadge } from "../utils/accountFamilyTree.js";
import { useI18n } from "../i18n/index.js";

const { tt } = useI18n();
const auth = useAuth();
const countryName = row => formatAccountRegionBadge({ marketLabel: row.country });
const protocol = ref("socks5"), entries = ref(""), items = ref([]);
const otherAccounts = ref([]);
const rows = computed(() => [...items.value, ...otherAccounts.value]);
const occupiedIps = computed(() => {
  const owners = new Map();
  for (const row of rows.value) {
    if (row.exit_ip && row.account_id) owners.set(row.exit_ip, (owners.get(row.exit_ip) || 0) + 1);
  }
  return owners;
});
const ipConflict = row => (occupiedIps.value.get(row.exit_ip) || 0) > (row.account_id ? 1 : 0);
const modeLabel = mode => ({
  pending: tt("待分配", "Pending"), manual: tt("手动代理", "Manual"), direct: tt("不使用代理", "No proxy"),
})[mode];
const filter = ref("all"), query = ref(""), page = ref(1);
const loading = ref(false), saving = ref(false), error = ref(""), summary = ref(""), hasErrors = ref(false);
const path = "/system/proxy-pool";
const check = ref({}), starting = ref(false);
const checking = computed(() => starting.value || !!check.value.running);
const done = computed(() => check.value.online + check.value.failed + check.value.skipped);
const percent = computed(() => check.value.total ? Math.round(100 * done.value / check.value.total) : 0);
const checkTitle = computed(() => {
  const c = check.value;
  if (c.queued) return tt("已排队，等待检测", "Queued for the next check");
  if (c.import_only) {
    if (c.interrupted) return tt("导入检测暂停，系统将自动重试", "Import check paused. The system will retry.");
    if (c.running) return tt("正在检测导入代理", "Checking imported proxies") + " · " + done.value + "/" + c.total;
    return tt("上次导入检测", "Last import check") + " · " + new Date(c.finished_at).toLocaleString();
  }
  if (c.country_retry) {
    if (c.running) return tt("正在重试识别代理国家或地区", "Retrying proxy country or region lookup") + " · " + done.value + "/" + c.total;
    return tt("上次地区识别重试", "Last location retry") + " · " + new Date(c.finished_at).toLocaleString();
  }
  if (c.interrupted) return tt("检测中断，请重试", "Check interrupted. Please retry.");
  if (c.running) return tt(`全池检测中 · ${done.value}/${c.total}`, `Checking all · ${done.value}/${c.total}`);
  return tt("上次全池检测", "Last full check") + " · " + new Date(c.finished_at).toLocaleString();
});
const filters = computed(() => [
  ["all", tt("全部", "All")], ["free", tt("空闲", "Free")],
  ["bound", tt("池内已关联", "Assigned in pool")],
  ...["manual", "pending", "direct"].map(key => [key, modeLabel(key)]),
  ["risk", tt("需关注", "Attention")],
]);
const flagged = row => ipConflict(row) || row.risk || row.geo_status === "region_mismatch";
function matches(row, key) {
  if (key === "risk") return flagged(row) || row.failures;
  if (key === "all") return true;
  if (key === "free") return !row.pending_check && !row.account_id && !row.risk && !row.failures && !ipConflict(row);
  if (key === "bound") return !row.mode && !!row.account_id;
  return row.mode === key;
}
const count = key => rows.value.filter(row => matches(row,key)).length;
const visible = computed(() => rows.value.filter(row => matches(row,filter.value) &&
  [row.address,row.account,row.exit_ip,row.id,row.country,countryName(row)].join(" ").toLowerCase().includes(query.value.trim().toLowerCase())));
function connection(row) {
  if (row.failures >= 2) return tt("不可用", "Offline");
  if (row.failures) return tt("连接失败", "Failed");
  return row.checked_at ? tt("可连接", "Online") : tt("待检测", "Pending");
}
function riskLabel(row) {
  const labels = {
    risk_lock_isolated: tt("单号锁定", "Account lock"), frozen_locked: tt("账号冻结", "Frozen"),
    risk_cascade: tt("出口熔断", "Risk hold"), network: tt("网络冷却", "Network cooldown"),
    shared_rate_limit: tt("共享限流", "Shared rate limit"), rate_limited: tt("限流", "Rate limited"),
    risk_isolated: tt("账号隔离", "Account isolated"),
  };
  if (row.risk) return labels[row.risk] || row.risk;
  return flagged(row) ? tt("地区不匹配", "Region mismatch") : tt("无已知风险", "No known risk");
}
let generation = 0, timer, disposed = false;
function scheduleRefresh() {
  clearTimeout(timer);
  if (!disposed && checking.value) timer = setTimeout(() => {
    if (!document.hidden && !saving.value && !starting.value && !loading.value) refresh();
    else scheduleRefresh();
  }, 2000);
}
async function checkAll() {
  if (checking.value || saving.value || !items.value.length) return;
  starting.value = true;
  generation++;
  loading.value = false;
  error.value = "";
  try {
    const res = await apiRequest(path + "/check", { method: "POST", csrfToken: auth.state.csrfToken, body: {} });
    check.value = (res?.data || res).check;
    await refresh();
  } catch (e) { error.value = e.message; }
  finally { starting.value = false; scheduleRefresh(); }
}
async function refresh() {
  const current = ++generation;
  loading.value = true;
  try {
    const res = await apiRequest(path, { method: "GET", bypassCache: true });
    if (current !== generation) return;
    const data = res?.data || res;
    items.value = data.items || [];
    otherAccounts.value = data.non_pool_accounts || [];
    check.value = data.check || {};
    page.value = Math.min(page.value, Math.max(1, Math.ceil(visible.value.length/25)));
    error.value = "";
  } catch (e) { if (current === generation) error.value = e.message; }
  finally { if (current === generation) { loading.value = false; scheduleRefresh(); } }
}
async function importEntries() {
  saving.value = true;
  summary.value = error.value = "";
  try {
    const res = await apiRequest(path, { method: "POST", csrfToken: auth.state.csrfToken, body: { protocol: protocol.value, entries: entries.value } });
    const { imported, duplicates, invalid_lines: invalid, check: currentCheck } = res?.data || res;
    if (currentCheck) check.value = currentCheck;
    hasErrors.value = !!invalid.length;
    summary.value = tt(`导入 ${imported} 条，重复 ${duplicates} 条`, `Imported ${imported}, skipped ${duplicates} duplicates`);
    if (invalid.length) summary.value += tt("，请检查原始行号 ", ". Check original lines ") + invalid.join(", ");
    entries.value = entries.value.split("\n").filter((_, i) => invalid.includes(i+1)).join("\n");
    await refresh();
  } catch (e) { error.value = e.message; }
  finally { saving.value = false; }
}
async function remove(row) {
  const message = row.account_id
    ? tt(`将 ${row.account} 切换至可用的空闲代理并移除 #${row.id}？没有可用代理时将取消移除。`, `Switch ${row.account} to a verified spare and remove #${row.id}? If none is available, the proxy will be kept.`)
    : tt(`移除空闲代理 #${row.id}？`, `Remove unassigned proxy #${row.id}?`);
  try { await ElMessageBox.confirm(message); } catch { return; }
  saving.value = true;
  try {
    await apiRequest(path + "/" + row.id + "?account_id=" + row.account_id, { method: "DELETE", csrfToken: auth.state.csrfToken });
    await refresh();
  } catch (e) { error.value = e.message; }
  finally { saving.value = false; }
}
onMounted(refresh);
onUnmounted(() => { disposed = true; generation++; clearTimeout(timer); });
</script>
<style scoped>
.pool-panel { display:grid; gap:16px; padding:clamp(16px, 2vw, 28px); border-radius:20px; grid-template-columns:minmax(0,1fr); }
.pool-bar { display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:12px; }
.pool-panel a { color:var(--el-color-primary); text-decoration:none; }
.pool-panel a:hover { text-decoration:underline; }
.pool-actions { display:flex; align-items:center; }
.pool-check { display:grid; gap:8px; font-size:13px; }
.pool-bar h2 { font-size:18px; margin:0; }
.pool-panel p, .pool-panel small { color:var(--el-text-color-secondary); font-size:13px; line-height:1.65; margin:4px 0 0; }
.pool-panel small { display:block; font-size:11px; }
.pool-panel :deep(textarea) { font:13px/1.7 ui-monospace,monospace; }
</style>
