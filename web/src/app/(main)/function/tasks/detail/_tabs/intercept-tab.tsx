"use client";

import * as React from "react";
import { toast } from "sonner";
import { BotIcon } from "lucide-react";

import { ApprovalRecords } from "@/components/approval-records";
import { Badge } from "@/components/ui/badge";
import { Switch } from "@/components/ui/switch";
import { api } from "@/lib/api";
import type { JudgeConfig } from "@/lib/types";

export function InterceptTab({ taskId }: { taskId: string }) {
  const [judgeCfg, setJudgeCfg] = React.useState<JudgeConfig | null>(null);
  const [loading, setLoading] = React.useState(true);
  const [saving, setSaving] = React.useState(false);

  React.useEffect(() => {
    let cancelled = false;
    setLoading(true);
    api
      .interceptGetJudgeConfig()
      .then((cfg) => {
        if (!cancelled) setJudgeCfg(cfg);
      })
      .catch((e) => {
        if (!cancelled) toast.error("加载模型兜底审批开关失败: " + (e as Error).message);
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [taskId]);

  const enabled = judgeCfg?.enabled ?? true;

  async function handleToggle(next: boolean) {
    if (!judgeCfg) return;
    const prev = judgeCfg;
    const updated: JudgeConfig = { ...judgeCfg, enabled: next };
    setJudgeCfg(updated);
    setSaving(true);
    try {
      await api.interceptSetJudgeConfig(updated);
      toast.success(next ? "已开启模型兜底审批" : "已关闭模型兜底审批");
    } catch (e) {
      setJudgeCfg(prev);
      toast.error("更新模型兜底审批失败: " + (e as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-violet-400/40 bg-violet-50/40 px-4 py-3 dark:bg-violet-950/20">
        <div className="flex items-center gap-2.5">
          <BotIcon className="h-5 w-5 shrink-0 text-violet-600" />
          <div>
            <div className="flex items-center gap-2">
              <span className="text-sm font-semibold leading-tight">模型兜底审批</span>
              <Badge variant={enabled ? "default" : "secondary"} className="h-5 px-1.5 text-[10px]">
                {enabled ? "已开启" : "已关闭"}
              </Badge>
            </div>
            <p className="mt-0.5 text-xs text-muted-foreground">
              全局开关（默认开启）：当拦截规则未命中时，是否交由模型进行语义审批（放行 / 转人工 / 拦截）
            </p>
          </div>
        </div>
        <Switch
          checked={enabled}
          disabled={loading || saving || !judgeCfg}
          onCheckedChange={handleToggle}
          aria-label="模型兜底审批"
        />
      </div>

      <ApprovalRecords key={taskId} taskId={taskId} />
    </div>
  );
}
