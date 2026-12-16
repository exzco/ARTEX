"use client";

import * as React from "react";

import Link from "next/link";

import {
  ArrowDownToLineIcon,
  ArrowUpRightIcon,
  BookmarkCheckIcon,
  CheckIcon,
  ChevronDownIcon,
  ChevronRightIcon,
  CopyIcon,
  FileTextIcon,
  GlobeIcon,
  RefreshCwIcon,
  SearchIcon,
  SendIcon,
  ServerIcon,
  ShieldAlertIcon,
  SparklesIcon,
} from "lucide-react";
import { toast } from "sonner";

import { CopyButton } from "@/components/copy-button";
import { HttpCodeBlock } from "@/components/http-code-block";
import { Markdown } from "@/components/markdown";
import { StatusBadge } from "@/components/status-badge";
import { Alert, AlertDescription } from "@/components/ui/alert";
import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Input } from "@/components/ui/input";
import { Select, SelectContent, SelectGroup, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Skeleton } from "@/components/ui/skeleton";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { api } from "@/lib/api";
import { buildCurlFromPacket } from "@/lib/poc-curl";
import { statusMeta } from "@/lib/status";
import type {
  AutoMatchedTraffic,
  Finding,
  FindingTrafficBinding,
  FindingTrafficDetail,
  Severity,
  TrafficEvidenceRole,
} from "@/lib/types";
import { cn, copyText } from "@/lib/utils";

const SEVERITY_RANK: Record<string, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const SEVERITY_ACCENT: Record<string, string> = {
  critical: "border-l-rose-500",
  high: "border-l-orange-500",
  medium: "border-l-amber-500",
  low: "border-l-sky-500",
};

const ROLE_LABELS: Record<TrafficEvidenceRole, string> = {
  proof: "漏洞证明",
  baseline: "正常对照",
  verification: "补充验证",
  supporting: "辅助证据",
};

function findingTitle(f: Finding): string {
  if (f.name?.trim()) return f.name.trim();
  if (f.vulnclass.trim()) return f.vulnclass.trim();
  return "未分类漏洞";
}

function findingKey(f: Finding): string {
  return f.finding_id ? f.finding_id : `${f.id}-${f.source_task_id ?? ""}`;
}

function findingDetailHref(f: Finding, taskId: string): string {
  if (!f.finding_id) return "";
  if (f.inherited) {
    return `/function/findings/detail?id=${f.finding_id}&context_task=${encodeURIComponent(taskId)}`;
  }
  return `/function/findings/detail?id=${f.finding_id}`;
}

function formatPacket(head: string | undefined, body: string): string {
  const cleanHead = head?.trimEnd() ?? "";
  if (cleanHead && body) return `${cleanHead}\n\n${body}`;
  if (cleanHead) return cleanHead;
  return body;
}

function conciseSummaryText(raw: string): string {
  let s = raw.trim();
  if (!s) return "";
  // 剔除括号中冗余的测时/状态/参数细节，突出核心问题与影响范围
  s = s
    .replace(/[（(][^）)]*(?:实测|耗时|security=|HTTP\s*\d{3}|需\s*\d+\s*级)[^）)]*[）)]/g, "")
    .replace(/\s*->\s*"[^"]*"/g, "")
    .replace(/\s+/g, " ")
    .trim();
  const sentences = s
    .split(/(?<=[。；;])/)
    .map((x) => x.trim())
    .filter(Boolean);
  if (sentences.length > 0) {
    let picked = sentences[0];
    if (picked.length < 48 && sentences.length > 1 && picked.length + sentences[1].length <= 120) {
      picked = `${picked}${sentences[1]}`;
    }
    return picked;
  }
  return s.length > 120 ? `${s.slice(0, 118)}…` : s;
}

function collectCleanAssetLines(
  finding: Finding,
  bindings: FindingTrafficBinding[],
  autoMatched: AutoMatchedTraffic[],
): string[] {
  const rootSet = new Set<string>();
  const apiSet = new Set<string>();
  const fallbackSet = new Set<string>();

  const pushCandidate = (rawInput: string) => {
    const cleaned = rawInput.trim().replace(/^(?:GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+/i, "");
    if (!cleaned) return;
    if (/^https?:\/\//i.test(cleaned)) {
      try {
        const u = new URL(cleaned);
        rootSet.add(u.origin);
        if (u.pathname && u.pathname !== "/") {
          apiSet.add(JSON.stringify({ origin: u.origin, path: u.pathname }));
        }
        return;
      } catch {
        // fallback below
      }
    }
    if (cleaned.startsWith("/")) {
      const pathOnly = cleaned.split("?")[0];
      if (pathOnly && pathOnly !== "/") {
        apiSet.add(JSON.stringify({ origin: "", path: pathOnly }));
      }
      return;
    }
    fallbackSet.add(cleaned);
  };

  for (const a of finding.assets ?? []) pushCandidate(a.label);
  for (const b of bindings) pushCandidate(b.snapshot.url);
  for (const m of autoMatched) pushCandidate(m.url);

  const origins = rootSet.size > 0 ? [...rootSet] : [...fallbackSet];
  const apis: string[] = [];
  const seenApi = new Set<string>();
  for (const serialized of apiSet) {
    const { origin, path } = JSON.parse(serialized) as { origin: string; path: string };
    const line = !origin || rootSet.has(origin) ? path : `${origin}${path}`;
    if (!seenApi.has(line)) {
      seenApi.add(line);
      apis.push(line);
    }
  }
  return [...origins, ...apis];
}

function SectionLabel({
  step,
  icon,
  title,
  extra,
}: {
  step?: string;
  icon: React.ReactNode;
  title: string;
  extra?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex items-center gap-2 text-xs font-semibold tracking-wide text-foreground/90">
        {step && (
          <span className="font-mono text-[11px] font-medium text-muted-foreground">{step.padStart(2, "0")}</span>
        )}
        <span className="text-primary/80">{icon}</span>
        <span>{title}</span>
      </div>
      {extra}
    </div>
  );
}

function HttpStatusBadge({ status }: { status: number }) {
  let cls = "border-muted text-muted-foreground";
  if (status >= 500) cls = "border-red-500/40 bg-red-500/10 text-red-600 dark:text-red-400";
  else if (status >= 400) cls = "border-amber-500/40 bg-amber-500/10 text-amber-600 dark:text-amber-400";
  else if (status >= 300) cls = "border-blue-500/40 bg-blue-500/10 text-blue-600 dark:text-blue-400";
  else if (status >= 200) cls = "border-emerald-500/40 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400";
  return (
    <Badge variant="outline" className={cn("font-mono text-[11px]", cls)}>
      HTTP {status}
    </Badge>
  );
}

function TrafficPacketPanel({
  step,
  title,
  icon,
  head,
  content,
  total,
  truncated,
  binary,
  busy,
  headerExtra,
  curlCommand,
  onLoadMore,
  onDownload,
}: {
  step?: string;
  title: string;
  icon: React.ReactNode;
  head?: string;
  content: string;
  total: number;
  truncated: boolean;
  binary: boolean;
  busy?: boolean;
  headerExtra?: React.ReactNode;
  curlCommand?: string;
  onLoadMore?: () => void;
  onDownload?: () => void;
}) {
  const raw = formatPacket(head, content);
  return (
    <div className="flex min-w-0 flex-col gap-2">
      <SectionLabel
        step={step}
        icon={icon}
        title={title}
        extra={
          <div className="flex flex-wrap items-center gap-1.5">
            {headerExtra}
            <span className="text-[11px] text-muted-foreground">
              {total.toLocaleString()} 字节{truncated ? " · 已截断" : ""}
            </span>
            {curlCommand && (
              <CopyButton
                text={curlCommand}
                label="复制 cURL"
                size="xs"
                successMessage="已复制请求 cURL"
                variant="ghost"
                className="h-6 px-2 text-xs"
              />
            )}
            {onDownload && (
              <Button type="button" variant="ghost" size="xs" onClick={onDownload}>
                <ArrowDownToLineIcon className="size-3" /> 下载
              </Button>
            )}
          </div>
        }
      />
      <div className="-mx-3 -my-3">
        <HttpCodeBlock raw={raw} />
      </div>
      {truncated && !binary && onLoadMore && (
        <div className="flex justify-end">
          <Button type="button" variant="outline" size="xs" disabled={busy} onClick={onLoadMore}>
            {busy ? "加载中…" : "加载更多正文"}
          </Button>
        </div>
      )}
    </div>
  );
}

function FindingReportCard({
  index,
  finding,
  taskId,
  open,
  onToggle,
}: {
  index: number;
  finding: Finding;
  taskId: string;
  open: boolean;
  onToggle: () => void;
}) {
  const fid = finding.finding_id;
  const contextTask = finding.inherited ? taskId : undefined;
  const detailHref = findingDetailHref(finding, taskId);

  const fetchedTokenRef = React.useRef<number>(-1);
  const [detailedReport, setDetailedReport] = React.useState<string>("");
  const [bindings, setBindings] = React.useState<FindingTrafficBinding[]>([]);
  const [autoMatched, setAutoMatched] = React.useState<AutoMatchedTraffic[]>([]);
  const [trafficLoading, setTrafficLoading] = React.useState(false);
  const [trafficError, setTrafficError] = React.useState("");
  const [selectedId, setSelectedId] = React.useState<string>("");
  const [packetCache, setPacketCache] = React.useState<Record<string, FindingTrafficDetail>>({});
  const [packetLoadingId, setPacketLoadingId] = React.useState<string>("");
  const [packetError, setPacketError] = React.useState<string>("");
  const [loadingMore, setLoadingMore] = React.useState(false);
  const [bindingBusy, setBindingBusy] = React.useState(false);
  const [showMarkdownReport, setShowMarkdownReport] = React.useState(false);
  const [aiReportGenerating, setAiReportGenerating] = React.useState(false);
  const [reloadToken, setReloadToken] = React.useState(0);

  // 展开卡片时懒加载详细 Markdown 报告与绑定/自动匹配的抓包流量。
  React.useEffect(() => {
    if (!open || !fid || fetchedTokenRef.current === reloadToken) return;
    fetchedTokenRef.current = reloadToken;
    let active = true;
    setTrafficLoading(true);
    setTrafficError("");
    void Promise.all([api.getFinding(fid, contextTask).catch(() => null), api.findingTraffic(fid, contextTask)])
      .then(([fullFinding, trafficResp]) => {
        if (!active) return;
        if (fullFinding?.report) {
          setDetailedReport(fullFinding.report);
        }
        const boundList = trafficResp?.bindings ?? [];
        const matchedList = trafficResp?.auto_matched ?? [];
        setBindings(boundList);
        setAutoMatched(matchedList);
        setSelectedId((prev) => {
          if (boundList.length > 0) {
            if (prev && boundList.some((b) => b.id === prev)) return prev;
            const proof = boundList.find((b) => b.role === "proof");
            return proof?.id ?? boundList[0]?.id ?? "";
          }
          if (matchedList.length > 0) {
            if (prev && matchedList.some((m) => m.traffic_id === prev)) return prev;
            return matchedList[0]?.traffic_id ?? "";
          }
          return "";
        });
      })
      .catch((e: Error) => {
        if (!active) return;
        fetchedTokenRef.current = -1;
        setTrafficError(e.message || "加载流量证据失败");
      })
      .finally(() => {
        if (active) setTrafficLoading(false);
      });
    return () => {
      active = false;
    };
  }, [open, fid, contextTask, reloadToken]);

  const isUsingBound = bindings.length > 0;

  // 若使用已持久化绑定证据，选中某条后按 binding_id 拉取报文预览。
  React.useEffect(() => {
    if (!open || !fid || !isUsingBound || !selectedId || packetCache[selectedId]) return;
    let active = true;
    setPacketLoadingId(selectedId);
    setPacketError("");
    api
      .findingTrafficDetail(fid, selectedId, contextTask)
      .then((detail) => {
        if (!active) return;
        setPacketCache((prev) => ({ ...prev, [selectedId]: detail }));
      })
      .catch((e: Error) => {
        if (!active) return;
        setPacketError(e.message || "加载报文详情失败");
      })
      .finally(() => {
        if (active) setPacketLoadingId("");
      });
    return () => {
      active = false;
    };
  }, [open, fid, isUsingBound, selectedId, contextTask, packetCache]);

  async function loadMore(side: "request" | "response") {
    if (!fid || !selectedId) return;
    const current = packetCache[selectedId];
    if (!current) return;
    setLoadingMore(true);
    try {
      const next = await api.findingTrafficBody(fid, selectedId, side, current[side].next_offset, contextTask);
      setPacketCache((prev) => {
        const cur = prev[selectedId];
        if (!cur) return prev;
        return {
          ...prev,
          [selectedId]: {
            ...cur,
            [side]: { ...next, content: cur[side].content + next.content },
          },
        };
      });
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setLoadingMore(false);
    }
  }

  async function pinAutoMatched(m: AutoMatchedTraffic) {
    if (!fid || finding.inherited || bindingBusy) return;
    setBindingBusy(true);
    try {
      const resp = await api.bindFindingTraffic(
        fid,
        [{ traffic_id: m.traffic_id, role: "proof", note: m.match_reason || "报告页自动匹配抓包并固定" }],
        contextTask,
      );
      setBindings(resp.bindings);
      setAutoMatched([]);
      setSelectedId(resp.bindings[0]?.id ?? "");
      toast.success("已固定为正式流量证据");
    } catch (e) {
      toast.error((e as Error).message);
    } finally {
      setBindingBusy(false);
    }
  }

  async function generateAiReport(refresh: boolean) {
    if (!fid) return;
    setAiReportGenerating(true);
    try {
      const res = await api.generateFindingAIReport(fid, refresh, contextTask);
      setDetailedReport(res.report);
      setShowMarkdownReport(true);
      toast.success(res.cached ? "已读取已保存的详细分析报告" : "AI 已生成详细分析报告");
    } catch (e) {
      toast.error((e as Error).message || "AI 生成分析报告失败");
    } finally {
      setAiReportGenerating(false);
    }
  }

  const title = findingTitle(finding);
  const conciseSummary = React.useMemo(() => conciseSummaryText(finding.summary), [finding.summary]);
  const assetLines = React.useMemo(
    () => collectCleanAssetLines(finding, bindings, autoMatched),
    [finding, bindings, autoMatched],
  );
  const activeBinding = isUsingBound ? (bindings.find((b) => b.id === selectedId) ?? null) : null;
  const activeDetail = isUsingBound && selectedId ? packetCache[selectedId] : undefined;
  const activeAuto = !isUsingBound ? (autoMatched.find((m) => m.traffic_id === selectedId) ?? autoMatched[0] ?? null) : null;

  let trafficBlock: React.ReactNode;
  if (trafficLoading && bindings.length === 0 && autoMatched.length === 0) {
    trafficBlock = (
      <div className="grid gap-6 xl:grid-cols-2">
        <Skeleton className="h-48 w-full" />
        <Skeleton className="h-48 w-full" />
      </div>
    );
  } else if (trafficError) {
    trafficBlock = (
      <Alert variant="destructive">
        <AlertDescription className="flex items-center justify-between gap-2">
          <span>{trafficError}</span>
          <Button type="button" size="xs" variant="outline" onClick={() => setReloadToken((n) => n + 1)}>
            重试
          </Button>
        </AlertDescription>
      </Alert>
    );
  } else if (!isUsingBound && autoMatched.length === 0) {
    trafficBlock = (
      <div className="grid gap-6 xl:grid-cols-2">
        <div className="flex flex-col gap-2 xl:border-r xl:border-border/60 xl:pr-6">
          <SectionLabel icon={<SendIcon className="size-3.5" />} title="真实请求" />
          <div className="flex flex-wrap items-center justify-between gap-2 py-3 text-xs text-muted-foreground">
            <span>暂未匹配到关联抓包请求（可能为非 HTTP 漏洞或未捕获该请求）</span>
            {detailHref && (
              <Link href={detailHref} className="inline-flex items-center gap-1 text-primary hover:underline">
                前往漏洞详情手动绑定 <ArrowUpRightIcon className="size-3" />
              </Link>
            )}
          </div>
        </div>
        <div className="flex flex-col gap-2">
          <SectionLabel icon={<ServerIcon className="size-3.5" />} title="响应" />
          <div className="py-3 text-xs text-muted-foreground">暂无对应的抓包响应报文</div>
        </div>
      </div>
    );
  } else if (isUsingBound) {
    trafficBlock = (
      <div className="flex flex-col gap-3">
        <div className="flex flex-col gap-2">
          <SectionLabel
            step="4"
            icon={<SendIcon className="size-3.5" />}
            title="关联证据"
            extra={<span className="text-[11px] text-muted-foreground">共 {bindings.length} 条正式证据</span>}
          />
          <div className="flex flex-col gap-1.5">
            {bindings.map((b, idx) => {
              const selected = b.id === selectedId;
              return (
                <button
                  key={b.id}
                  type="button"
                  onClick={() => setSelectedId(b.id)}
                  className={cn(
                    "flex w-full items-center justify-between gap-3 rounded-lg border px-3 py-2 text-left text-xs transition-colors",
                    selected
                      ? "border-primary/45 bg-primary/8 font-medium text-foreground"
                      : "border-border/50 bg-muted/25 text-muted-foreground hover:bg-muted/50 hover:text-foreground",
                  )}
                >
                  <div className="flex min-w-0 flex-1 items-center gap-2">
                    <span className="shrink-0 font-mono text-[11px] text-muted-foreground">
                      #{idx + 1}
                    </span>
                    <Badge variant="outline" className="h-5 shrink-0 px-1.5 text-[10px]">
                      {ROLE_LABELS[b.role] ?? b.role}
                    </Badge>
                    <span className="shrink-0 font-mono font-semibold text-[11px]">{b.snapshot.method}</span>
                    <span className="min-w-0 flex-1 truncate font-mono">{b.snapshot.url}</span>
                  </div>
                  <span className="shrink-0 font-mono text-[11px] opacity-85">HTTP {b.snapshot.status}</span>
                </button>
              );
            })}
          </div>
        </div>
        {activeBinding?.note && <p className="text-xs text-muted-foreground">证据说明：{activeBinding.note}</p>}
        {packetError && (
          <Alert variant="destructive">
            <AlertDescription>{packetError}</AlertDescription>
          </Alert>
        )}
        {packetLoadingId === selectedId && !activeDetail && (
          <div className="grid gap-6 xl:grid-cols-2">
            <Skeleton className="h-48 w-full" />
            <Skeleton className="h-48 w-full" />
          </div>
        )}
        {activeDetail && (
          <div className="grid gap-6 xl:grid-cols-2">
            <div className="min-w-0 xl:border-r xl:border-border/60 xl:pr-6">
              <TrafficPacketPanel
                title="真实请求"
                icon={<SendIcon className="size-3.5" />}
                head={activeDetail.binding.snapshot.req_head}
                content={activeDetail.request.content}
                total={activeDetail.request.total}
                truncated={activeDetail.request.truncated}
                binary={activeDetail.request.binary}
                busy={loadingMore}
                curlCommand={buildCurlFromPacket({
                  method: activeDetail.binding.snapshot.method || "GET",
                  url: activeDetail.binding.snapshot.url,
                  reqHead: activeDetail.binding.snapshot.req_head,
                  reqBody: activeDetail.request.content,
                  binary: activeDetail.request.binary,
                })}
                headerExtra={
                  <Badge variant="secondary" className="font-mono text-[11px]">
                    {activeDetail.binding.snapshot.method || "HTTP"}
                  </Badge>
                }
                onLoadMore={() => void loadMore("request")}
                onDownload={() =>
                  void api
                    .downloadFindingTrafficBody(fid ?? "", activeDetail.binding.id, "request", contextTask)
                    .catch((e: Error) => toast.error(e.message))
                }
              />
            </div>
            <div className="min-w-0">
              <TrafficPacketPanel
                title="响应"
                icon={<ServerIcon className="size-3.5" />}
                head={activeDetail.binding.snapshot.resp_head}
                content={activeDetail.response.content}
                total={activeDetail.response.total}
                truncated={activeDetail.response.truncated}
                binary={activeDetail.response.binary}
                busy={loadingMore}
                headerExtra={<HttpStatusBadge status={activeDetail.binding.snapshot.status} />}
                onLoadMore={() => void loadMore("response")}
                onDownload={() =>
                  void api
                    .downloadFindingTrafficBody(fid ?? "", activeDetail.binding.id, "response", contextTask)
                    .catch((e: Error) => toast.error(e.message))
                }
              />
            </div>
          </div>
        )}
      </div>
    );
  } else if (activeAuto) {
    trafficBlock = (
      <div className="flex flex-col gap-3">
        <div className="flex flex-col gap-2">
          <SectionLabel
            step="4"
            icon={<SendIcon className="size-3.5" />}
            title="关联证据"
            extra={
              <div className="flex flex-wrap items-center gap-2">
                <Badge variant="secondary" className="gap-1 text-[11px]">
                  <SparklesIcon className="size-3" /> 自动匹配抓包 {autoMatched.length} 条
                </Badge>
                {fid && !finding.inherited && (
                  <Button
                    type="button"
                    size="xs"
                    variant="outline"
                    disabled={bindingBusy}
                    onClick={() => void pinAutoMatched(activeAuto)}
                  >
                    <BookmarkCheckIcon className="size-3" />
                    {bindingBusy ? "固定中…" : "固定为正式证据"}
                  </Button>
                )}
              </div>
            }
          />
          <div className="flex flex-col gap-1.5">
            {autoMatched.map((m, idx) => {
              const selected = m.traffic_id === activeAuto.traffic_id;
              return (
                <button
                  key={m.traffic_id}
                  type="button"
                  onClick={() => setSelectedId(m.traffic_id)}
                  className={cn(
                    "flex w-full items-center justify-between gap-3 rounded-lg border px-3 py-2 text-left text-xs transition-colors",
                    selected
                      ? "border-primary/45 bg-primary/8 font-medium text-foreground"
                      : "border-border/50 bg-muted/25 text-muted-foreground hover:bg-muted/50 hover:text-foreground",
                  )}
                >
                  <div className="flex min-w-0 flex-1 items-center gap-2">
                    <span className="shrink-0 font-mono text-[11px] text-muted-foreground">#{idx + 1}</span>
                    <span className="shrink-0 font-mono font-semibold text-[11px]">{m.method}</span>
                    <span className="min-w-0 flex-1 truncate font-mono">{m.url}</span>
                  </div>
                  <span className="shrink-0 font-mono text-[11px] opacity-85">HTTP {m.status}</span>
                </button>
              );
            })}
          </div>
        </div>
        {activeAuto.match_reason && (
          <p className="text-xs text-muted-foreground">匹配依据：{activeAuto.match_reason}</p>
        )}
        <div className="grid gap-6 xl:grid-cols-2">
          <div className="min-w-0 xl:border-r xl:border-border/60 xl:pr-6">
            <TrafficPacketPanel
              title="真实请求"
              icon={<SendIcon className="size-3.5" />}
              head={activeAuto.req_head}
              content={activeAuto.req_body}
              total={activeAuto.req_len}
              truncated={activeAuto.req_truncated}
              binary={activeAuto.req_binary}
              curlCommand={buildCurlFromPacket({
                method: activeAuto.method || "GET",
                url: activeAuto.url,
                reqHead: activeAuto.req_head,
                reqBody: activeAuto.req_body,
                binary: activeAuto.req_binary,
              })}
              headerExtra={
                <Badge variant="secondary" className="font-mono text-[11px]">
                  {activeAuto.method || "HTTP"}
                </Badge>
              }
            />
          </div>
          <div className="min-w-0">
            <TrafficPacketPanel
              title="响应"
              icon={<ServerIcon className="size-3.5" />}
              head={activeAuto.resp_head}
              content={activeAuto.resp_body}
              total={activeAuto.resp_len}
              truncated={activeAuto.resp_truncated}
              binary={activeAuto.resp_binary}
              headerExtra={<HttpStatusBadge status={activeAuto.status} />}
            />
          </div>
        </div>
      </div>
    );
  }

  const evidenceCountLabel = isUsingBound
    ? `正式证据 ${bindings.length} 条`
    : autoMatched.length > 0
      ? `匹配抓包 ${autoMatched.length} 条`
      : `流量证据 ${finding.traffic_count ?? 0} 条`;

  return (
    <Card
      className={cn(
        "overflow-hidden rounded-xl border border-border/75 bg-card shadow-xs border-l-4 transition-shadow hover:shadow-sm",
        SEVERITY_ACCENT[finding.severity] ?? "border-l-border",
      )}
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-border/60 bg-muted/20 px-6 py-3.5">
        <button type="button" onClick={onToggle} className="flex min-w-0 flex-1 items-center gap-2.5 text-left">
          {open ? (
            <ChevronDownIcon className="size-4 shrink-0 text-muted-foreground" />
          ) : (
            <ChevronRightIcon className="size-4 shrink-0 text-muted-foreground" />
          )}
          <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[11px] font-semibold text-muted-foreground">
            #{String(index + 1).padStart(2, "0")}
          </span>
          <StatusBadge domain="severity" value={finding.severity} dot />
          <span className="truncate font-semibold text-[15px] text-foreground">{title}</span>
          {finding.vulnclass && finding.vulnclass !== finding.name && (
            <Badge variant="outline" className="hidden font-mono text-[11px] text-muted-foreground sm:inline-flex">
              {finding.vulnclass}
            </Badge>
          )}
          {finding.inherited && finding.source_task_id && (
            <Badge variant="outline" className="text-[11px]">
              继承自 #{finding.source_task_id}
            </Badge>
          )}
        </button>
        <div className="flex flex-wrap items-center gap-2">
          <Badge variant="secondary" className="text-[11px]">
            {evidenceCountLabel}
          </Badge>
          <StatusBadge domain="finding" value={finding.status} dot />
          {detailHref && (
            <Link
              href={detailHref}
              className="inline-flex items-center gap-0.5 text-xs text-muted-foreground hover:text-primary"
            >
              详情 <ArrowUpRightIcon className="size-3" />
            </Link>
          )}
        </div>
      </div>

      {open && (
        <CardContent className="divide-y divide-border/60 p-0">
          {/* 01. 漏洞描述 */}
          <div className="flex flex-col gap-2.5 px-6 py-4">
            <SectionLabel
              step="1"
              icon={<ShieldAlertIcon className="size-3.5" />}
              title="漏洞描述"
              extra={
                <span className="text-[11px] text-muted-foreground">
                  发现于 {new Date(finding.ts).toLocaleString("zh-CN")}
                </span>
              }
            />
            {conciseSummary ? (
              <p className="border-l-2 border-primary/40 pl-3 text-[13px] leading-relaxed text-foreground/90">
                {conciseSummary}
              </p>
            ) : (
              <p className="text-xs text-muted-foreground">暂无漏洞描述</p>
            )}
          </div>

          {/* 02. 资产地址（竖列排放，URL 在上，API 直接列于下方，无框区分） */}
          <div className="flex flex-col gap-2 px-6 py-4">
            <SectionLabel
              step="2"
              icon={<GlobeIcon className="size-3.5" />}
              title="资产地址"
              extra={<span className="text-[11px] text-muted-foreground">共 {assetLines.length} 项</span>}
            />
            {assetLines.length > 0 ? (
              <div className="flex flex-col gap-1">
                {assetLines.map((line) => (
                  <div key={line} className="group flex items-center gap-2 py-0.5">
                    <code className="min-w-0 break-all font-mono text-xs text-foreground/90">{line}</code>
                    <CopyButton
                      text={line}
                      label=""
                      size="icon-xs"
                      successMessage="已复制资产地址"
                      variant="ghost"
                      className="size-5 shrink-0 opacity-0 transition-opacity group-hover:opacity-100"
                    />
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">暂未关联具体资产地址</p>
            )}
          </div>

          {/* 03. 详细分析报告（正常 vs 异常对比、利用方式、潜在风险） */}
          <div className="flex flex-col gap-2.5 px-6 py-4">
            <SectionLabel
              step="3"
              icon={<FileTextIcon className="size-3.5" />}
              title="详细分析报告"
              extra={
                <div className="flex flex-wrap items-center gap-1.5">
                  {fid && !finding.inherited && (
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      disabled={aiReportGenerating}
                      onClick={() => void generateAiReport(Boolean(detailedReport.trim()))}
                    >
                      {detailedReport.trim() ? (
                        <RefreshCwIcon className={cn("size-3", aiReportGenerating && "animate-spin")} />
                      ) : (
                        <SparklesIcon className="size-3" />
                      )}
                      {aiReportGenerating
                        ? "生成中…"
                        : detailedReport.trim()
                          ? "重新生成"
                          : "AI 生成分析报告"}
                    </Button>
                  )}
                  {detailedReport.trim() && (
                    <>
                      <CopyButton
                        text={detailedReport}
                        label="复制报告"
                        successMessage="已复制详细分析报告"
                        variant="ghost"
                        size="xs"
                        className="h-6 px-2 text-xs"
                      />
                      <Button
                        type="button"
                        size="xs"
                        variant="ghost"
                        onClick={() => setShowMarkdownReport((v) => !v)}
                      >
                        {showMarkdownReport ? "收起" : "展开查看"}
                      </Button>
                    </>
                  )}
                </div>
              }
            />
            {detailedReport.trim() ? (
              showMarkdownReport ? (
                <div className="rounded-lg border border-border/50 bg-muted/20 p-4">
                  <Markdown text={detailedReport} />
                </div>
              ) : (
                <p className="text-xs text-muted-foreground">
                  已生成含「正常/异常行为对比、利用方式与潜在风险」的完整分析报告，点击右上角「展开查看」。
                </p>
              )
            ) : (
              <p className="text-xs text-muted-foreground">
                暂无详细分析报告；点击右上角「AI 生成分析报告」可基于真实抓包生成正常与异常行为对比、利用方式及潜在风险分析。
              </p>
            )}
          </div>

          {/* 04. 关联证据（竖列流 + 真实请求/响应左右对比） */}
          <div className="px-6 py-4">{trafficBlock}</div>
        </CardContent>
      )}
    </Card>
  );
}

export function ReportTab({ taskId }: { taskId: string }) {
  const [findings, setFindings] = React.useState<Finding[]>([]);
  const [markdown, setMarkdown] = React.useState<string>("");
  const [loading, setLoading] = React.useState(true);
  const [copied, setCopied] = React.useState(false);
  const [viewMode, setViewMode] = React.useState<"structured" | "markdown">("structured");
  const [query, setQuery] = React.useState("");
  const [severityFilter, setSeverityFilter] = React.useState<"all" | Severity>("all");
  const [expandedKeys, setExpandedKeys] = React.useState<Record<string, boolean>>({});

  React.useEffect(() => {
    let active = true;
    setLoading(true);
    void Promise.all([api.findings(taskId).catch(() => []), api.report(taskId).catch(() => "")])
      .then(([list, md]) => {
        if (!active) return;
        const sorted = [...list].sort((a, b) => {
          const ra = SEVERITY_RANK[a.severity] ?? 9;
          const rb = SEVERITY_RANK[b.severity] ?? 9;
          if (ra !== rb) return ra - rb;
          return new Date(b.ts).getTime() - new Date(a.ts).getTime();
        });
        setFindings(sorted);
        setMarkdown(md);
        const initialOpen: Record<string, boolean> = {};
        const defaultCount = sorted.length <= 6 ? sorted.length : 3;
        for (const f of sorted.slice(0, defaultCount)) {
          initialOpen[findingKey(f)] = true;
        }
        setExpandedKeys(initialOpen);
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
    };
  }, [taskId]);

  const counts = React.useMemo(() => {
    const out = { critical: 0, high: 0, medium: 0, low: 0, traffic: 0 };
    for (const f of findings) {
      if (f.severity === "critical") out.critical++;
      else if (f.severity === "high") out.high++;
      else if (f.severity === "medium") out.medium++;
      else if (f.severity === "low") out.low++;
      if ((f.traffic_count ?? 0) > 0) out.traffic++;
    }
    return out;
  }, [findings]);

  const filtered = React.useMemo(() => {
    const q = query.trim().toLowerCase();
    return findings.filter((f) => {
      if (severityFilter !== "all" && f.severity !== severityFilter) return false;
      if (!q) return true;
      const haystack = [f.name, f.vulnclass, f.summary, f.evidence, ...(f.assets ?? []).map((a) => a.label)]
        .filter(Boolean)
        .join("\n")
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [findings, query, severityFilter]);

  const allExpanded = filtered.length > 0 && filtered.every((f) => expandedKeys[findingKey(f)]);

  function toggleAll() {
    if (allExpanded) {
      setExpandedKeys({});
      return;
    }
    const next: Record<string, boolean> = {};
    for (const f of filtered) {
      next[findingKey(f)] = true;
    }
    setExpandedKeys(next);
  }

  async function copyMarkdown() {
    if (!markdown) return;
    const ok = await copyText(markdown);
    if (ok) {
      setCopied(true);
      toast.success("已复制 Markdown 报告");
      setTimeout(() => setCopied(false), 1500);
    } else {
      toast.error("复制失败，请手动选择文本复制");
    }
  }

  function downloadMarkdown() {
    if (!markdown) return;
    const blob = new Blob([markdown], { type: "text/markdown;charset=utf-8" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `artex-report-task-${taskId}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  return (
    <div className="flex flex-col gap-4">
      <Card>
        <CardHeader className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
          <div>
            <CardTitle className="flex items-center gap-2 text-base">
              <FileTextIcon className="size-4" /> 渗透测试报告
            </CardTitle>
            <CardDescription className="mt-1 flex flex-wrap items-center gap-2 text-xs">
              <span>按「漏洞描述 · 资产地址 · 详细分析报告 · 关联证据（含真实请求与 cURL）」结构化呈现</span>
              <Badge variant="secondary">共 {findings.length} 个漏洞</Badge>
              {counts.critical > 0 && <Badge variant="destructive">严重 {counts.critical}</Badge>}
              {counts.high > 0 && <Badge variant="outline">高危 {counts.high}</Badge>}
              {counts.medium > 0 && <Badge variant="outline">中危 {counts.medium}</Badge>}
              {counts.low > 0 && <Badge variant="outline">低危 {counts.low}</Badge>}
              {counts.traffic > 0 && <Badge variant="outline">正式证据 {counts.traffic} 项</Badge>}
            </CardDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {markdown && (
              <>
                <Button type="button" size="sm" variant="outline" onClick={() => void copyMarkdown()}>
                  {copied ? <CheckIcon /> : <CopyIcon />} 复制 Markdown
                </Button>
                <Button type="button" size="sm" variant="outline" onClick={downloadMarkdown}>
                  <ArrowDownToLineIcon /> 下载 .md
                </Button>
              </>
            )}
          </div>
        </CardHeader>

        <CardContent>
          {loading ? (
            <div className="flex flex-col gap-3">
              <Skeleton className="h-24 w-full" />
              <Skeleton className="h-48 w-full" />
            </div>
          ) : (
            <Tabs value={viewMode} onValueChange={(v) => setViewMode(v as "structured" | "markdown")}>
              <div className="mb-4 flex flex-wrap items-center justify-between gap-3">
                <TabsList>
                  <TabsTrigger value="structured">结构化视图 ({findings.length})</TabsTrigger>
                  <TabsTrigger value="markdown">Markdown 原文</TabsTrigger>
                </TabsList>

                {viewMode === "structured" && findings.length > 0 && (
                  <div className="flex flex-wrap items-center gap-2">
                    <div className="relative">
                      <SearchIcon className="pointer-events-none absolute top-2 left-2.5 size-3.5 text-muted-foreground" />
                      <Input
                        value={query}
                        onChange={(e) => setQuery(e.target.value)}
                        placeholder="搜索漏洞名称、资产地址、PoC…"
                        className="h-8 w-56 pl-8 text-xs"
                      />
                    </div>
                    <Select value={severityFilter} onValueChange={(v) => setSeverityFilter(v as "all" | Severity)}>
                      <SelectTrigger size="sm" className="h-8 w-28 text-xs">
                        <SelectValue placeholder="严重等级" />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectGroup>
                          <SelectItem value="all">全部等级</SelectItem>
                          <SelectItem value="critical">{statusMeta("severity", "critical").label}</SelectItem>
                          <SelectItem value="high">{statusMeta("severity", "high").label}</SelectItem>
                          <SelectItem value="medium">{statusMeta("severity", "medium").label}</SelectItem>
                          <SelectItem value="low">{statusMeta("severity", "low").label}</SelectItem>
                        </SelectGroup>
                      </SelectContent>
                    </Select>
                    <Button type="button" size="sm" variant="outline" onClick={toggleAll}>
                      {allExpanded ? "全部收起" : "全部展开"}
                    </Button>
                  </div>
                )}
              </div>

              <TabsContent value="structured" className="mt-0 flex flex-col gap-4">
                {findings.length === 0 && (
                  <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-sm text-muted-foreground">
                    <FileTextIcon className="size-8 opacity-40" />
                    暂无已确认漏洞
                  </div>
                )}
                {findings.length > 0 && filtered.length === 0 && (
                  <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-12 text-sm text-muted-foreground">
                    没有匹配当前筛选条件的漏洞
                  </div>
                )}
                {filtered.map((f, idx) => {
                  const key = findingKey(f);
                  return (
                    <FindingReportCard
                      key={key}
                      index={idx}
                      finding={f}
                      taskId={taskId}
                      open={!!expandedKeys[key]}
                      onToggle={() =>
                        setExpandedKeys((prev) => ({
                          ...prev,
                          [key]: !prev[key],
                        }))
                      }
                    />
                  );
                })}
              </TabsContent>

              <TabsContent value="markdown" className="mt-0">
                {markdown ? (
                  <div className="max-h-[68vh] overflow-auto rounded-md border bg-muted/20 p-4">
                    <Markdown text={markdown} />
                  </div>
                ) : (
                  <div className="flex flex-col items-center justify-center gap-2 rounded-md border border-dashed py-16 text-sm text-muted-foreground">
                    <FileTextIcon className="size-8 opacity-40" />
                    暂无 Markdown 报告
                  </div>
                )}
              </TabsContent>
            </Tabs>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
