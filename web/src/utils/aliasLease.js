import { tt } from "../i18n/index.js";

export function leaseReleaseAction(leaseId, state, address) {
  const used = state === "used";
  if (!leaseId || (!used && state !== "leased")) return null;
  return {
    path: `/pool/leases/${encodeURIComponent(leaseId)}/release${used ? "?release_used=1" : ""}`,
    confirm: {
      title: used ? tt("释放已用邮箱", "Release used mailbox") : tt("释放邮箱", "Release mailbox"),
      message: used
        ? tt(
            "确认释放 {address}？释放后将轮换凭据，邮箱可重新分配。新项目可能收到原项目的邮件。共用邮箱会保留现有链接，解除共享前不会重新分配。",
            "Release {address}? Credentials will rotate and the address can be reassigned. A new project may receive mail intended for the previous project. Shared mailboxes keep their links and stay out of inventory until unlinked.",
            { address },
          )
        : tt("确认释放 {address}？将轮换凭据并归还库存。", "Release {address}, rotate credentials and return it to inventory?", { address }),
      options: {
        type: "warning",
        confirmButtonText: tt("确认释放", "Release"),
        cancelButtonText: tt("取消", "Cancel"),
        autofocus: false,
      },
    },
  };
}

export function planAliasDeletion(ids, occupiedIds) {
  if (!Array.isArray(occupiedIds) || occupiedIds.some((id) => !Number.isSafeInteger(Number(id)) || Number(id) < 1)) {
    throw new Error(tt("无法确认邮箱占用状态，请刷新后重试。", "Unable to check occupancy. Refresh and retry."));
  }
  const occupied = new Set(occupiedIds.map(String));
  const targets = ids.filter((id) => !occupied.has(String(id)));
  const skipped = ids.length - targets.length;
  const count = targets.length;
  if (!count) {
    return {
      targets,
      message: tt("所选 {skipped} 个邮箱均被占用，未提交删除任务。", "All {skipped} selected mailboxes are occupied. No deletion submitted.", { skipped }),
    };
  }
  return {
    targets,
    message: skipped
      ? tt(
          "所选 {total} 个邮箱中有 {skipped} 个被占用，将保留这些邮箱及其租约。是否从 iCloud 永久删除其余 {count} 个邮箱并清除本地记录？删除后无法恢复。",
          "{skipped} of {total} mailboxes are occupied. Keep them and their leases, and permanently delete the other {count} from iCloud and local storage? This cannot be undone.",
          { total: ids.length, skipped, count },
        )
      : tt(
          "将从 iCloud 永久删除所选 {count} 个邮箱，并清除本地记录。删除后无法恢复。",
          "Permanently delete {count} selected mailboxes from iCloud and local storage? This cannot be undone.",
          { count },
        ),
    confirmButtonText: skipped
      ? tt("跳过占用，删除其余 {count} 个", "Skip occupied and delete {count}", { count })
      : tt("永久删除", "Delete permanently"),
  };
}
