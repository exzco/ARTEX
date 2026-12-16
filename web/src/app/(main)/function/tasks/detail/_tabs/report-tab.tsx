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
  TerminalIcon,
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
import { buildCurlFromPacket, convertStepsToCurl } from "@/lib/poc-curl";
import { statusMeta } from "@/lib/status";
import type {
  AutoMatchedTraffic,
  Finding,
  FindingPoCCurl,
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

interface PocStep {
  action: string;
  result?: string;
}

interface ParsedPoc {
  preconditions: string[];
  steps: PocStep[];
  notes: string[];
  rawText: string;
}

function splitActionAndResult(line: string): PocStep {
  const arrowMatch = /\s*(?:->|→)\s*/.exec(line);
  if (!arrowMatch || arrowMatch.index === undefined) {
    return { action: line };
  }
  const idx = arrowMatch.index;
  const action = line.slice(0, idx).trim();
  const result = line.slice(idx + arrowMatch[0].length).trim();
  if (!action) return { action: result };
  return result ? { action, result } : { action };
}

function parsePocEvidence(raw: string): ParsedPoc {
  let text = raw.trim();
  const preconditions: string[] = [];
  const notes: string[] = [];

  if (text.startsWith("{")) {
    try {
      const obj = JSON.parse(text) as { by?: string; poc?: string };
      if (typeof obj.poc === "string" && obj.poc.trim()) {
        if (typeof obj.by === "string" && obj.by.trim()) {
          preconditions.push(`验证方式：${obj.by.trim()}`);
        }
        text = obj.poc.trim();
      }
    } catch {
      // Keep original text when evidence is plain prose/command output.
    }
  }

  const lines = text.replaceAll("\r\n", "\n").split("\n");
  const groupedLines: string[] = [];
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (!trimmed) continue;

    if (/^(Cookie:|前置|前提|环境[:：])/i.test(trimmed)) {
      preconditions.push(trimmed);
      continue;
    }
    if (/^(本地留存|产物|说明|备注)[:：]/.test(trimmed)) {
      notes.push(trimmed);
      continue;
    }
    // Continuation lines under numbered steps (e.g. indented GET/payload lines under "1) ...")
    if (/^\s+/.test(rawLine) && groupedLines.length > 0 && !/^[0-9]+[).]\s*/.test(trimmed)) {
      groupedLines[groupedLines.length - 1] = `${groupedLines[groupedLines.length - 1]}\n${trimmed}`;
      continue;
    }
    // Response lines paired with the preceding request line
    if (/^(Response|响应|返回)\b/i.test(trimmed) && groupedLines.length > 0) {
      groupedLines[groupedLines.length - 1] = `${groupedLines[groupedLines.length - 1]} -> ${trimmed}`;
      continue;
    }
    groupedLines.push(trimmed);
  }

  const semiSplitRe =
    /；\s*|;\s+(?=(?:[a-zA-Z_][a-zA-Z0-9_]{0,20}=|GET\s+|POST\s+|PUT\s+|DELETE\s+|PATCH\s+|UNION\s+|Cookie:|Response|[0-9]+[).]\s*))/;

  const steps: PocStep[] = [];
  for (const block of groupedLines) {
    // If block has internal newlines (numbered section with sub-lines), keep as a cohesive step.
    if (block.includes("\n")) {
      const cleaned = block.replace(/^[0-9]+[).]\s*/, "").trim();
      steps.push(splitActionAndResult(cleaned));
      continue;
    }
    for (const part of block.split(semiSplitRe)) {
      const cleanPart = part.trim().replace(/^[0-9]+[).]\s*/, "");
      if (cleanPart) {
        steps.push(splitActionAndResult(cleanPart));
      }
    }
  }

  return { preconditions, steps, notes, rawText: text };
}

function collectAssetAddresses(
  finding: Finding,
  bindings: FindingTrafficBinding[],
  autoMatched: AutoMatchedTraffic[],
): { key: string; kind: string; value: string }[] {
  const seen = new Set<string>();
  const out: { key: string; kind: string; value: string }[] = [];

  for (const a of finding.assets ?? []) {
    const label = a.label.trim();
    if (!label) continue;
    const normalized = label.replace(/^[A-Z]+\s+/, "");
    seen.add(label);
    seen.add(normalized);
    out.push({ key: `asset-${a.id}`, kind: a.type, value: label });
  }

  for (const b of bindings) {
    const rawUrl = b.snapshot.url.trim();
    if (!rawUrl || seen.has(rawUrl)) continue;
    seen.add(rawUrl);
    out.push({
      key: `traffic-${b.id}`,
      kind: b.snapshot.method ? `${b.snapshot.method} URL` : "URL",
      value: rawUrl,
    });
  }

  for (const m of autoMatched) {
    const rawUrl = m.url.trim();
    if (!rawUrl || seen.has(rawUrl)) continue;
    seen.add(rawUrl);
    out.push({
      key: `auto-${m.traffic_id}`,
      kind: m.method ? `${m.method} URL` : "URL",
      value: rawUrl,
    });
  }

  return out;
}

function SectionLabel({
  step,
  icon,
  title,
  extra,
}: {
  step: string;
  icon: React.ReactNode;
  title: string;
  extra?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-center justify-between gap-2">
      <div className="flex items-center gap-2 font-semibold text-foreground text-xs tracking-wide">
        <span className="inline-flex size-5 items-center justify-center rounded-full bg-primary/10 font-mono text-[11px] text-primary">
          {step}
        </span>
        <span className="text-muted-foreground">{icon}</span>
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
  step: string;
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
  const [showRawPoc, setShowRawPoc] = React.useState(false);
  const [showMarkdownReport, setShowMarkdownReport] = React.useState(false);
  const [aiPocCurl, setAiPocCurl] = React.useState<FindingPoCCurl | null>(finding.poc_curl ?? null);
  const [aiGenerating, setAiGenerating] = React.useState(false);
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
        if (fullFinding?.poc_curl?.steps?.length) {
          setAiPocCurl(fullFinding.poc_curl);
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

  async function generateAiPocCurl(refresh: boolean) {
    if (!fid) return;
    setAiGenerating(true);
    try {
      const res = await api.generateFindingPoCCurl(fid, refresh, contextTask);
      setAiPocCurl(res);
      setShowRawPoc(false);
      toast.success(res.cached ? "已读取已缓存的 AI 推理 cURL" : "AI 已生成可复现 cURL 指令");
    } catch (e) {
      toast.error((e as Error).message || "AI 推理生成失败");
    } finally {
      setAiGenerating(false);
    }
  }

  const title = findingTitle(finding);
  const assets = collectAssetAddresses(finding, bindings, autoMatched);
  const parsedPoc = React.useMemo(() => parsePocEvidence(finding.evidence), [finding.evidence]);
  const activeBinding = isUsingBound ? (bindings.find((b) => b.id === selectedId) ?? null) : null;
  const activeDetail = isUsingBound && selectedId ? packetCache[selectedId] : undefined;
  const activeAuto = !isUsingBound ? (autoMatched.find((m) => m.traffic_id === selectedId) ?? autoMatched[0] ?? null) : null;
  const ruleCurlSteps = React.useMemo(
    () =>
      convertStepsToCurl(parsedPoc.steps, {
        preconditions: parsedPoc.preconditions,
        assetUrls: assets.map((a) => a.value),
        trafficMethod: activeDetail?.binding.snapshot.method ?? activeAuto?.method,
        trafficUrl: activeDetail?.binding.snapshot.url ?? activeAuto?.url,
        trafficReqHead: activeDetail?.binding.snapshot.req_head ?? activeAuto?.req_head,
        trafficReqBody: activeDetail?.request.content ?? activeAuto?.req_body,
      }),
    [parsedPoc, assets, activeDetail, activeAuto],
  );
  const usingAiSteps = Boolean(aiPocCurl?.steps?.length);
  const displaySteps = React.useMemo(() => {
    if (aiPocCurl?.steps?.length) {
      return aiPocCurl.steps.map((s, index) => ({
        index,
        curl: s.curl,
        converted: true,
        sourceAction: parsedPoc.steps[index]?.action ?? "",
        result: s.expected || parsedPoc.steps[index]?.result,
        note: s.note,
      }));
    }
    return ruleCurlSteps;
  }, [aiPocCurl, parsedPoc.steps, ruleCurlSteps]);
  const allCurlScript = React.useMemo(
    () =>
      displaySteps
        .filter((s) => s.converted)
        .map((s) => s.curl)
        .join("\n"),
    [displaySteps],
  );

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
          <SectionLabel step="4" icon={<SendIcon className="size-3.5" />} title="真实请求" />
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
          <SectionLabel step="5" icon={<ServerIcon className="size-3.5" />} title="响应" />
          <div className="py-3 text-xs text-muted-foreground">暂无对应的抓包响应报文</div>
        </div>
      </div>
    );
  } else if (isUsingBound) {
    trafficBlock = (
      <div className="flex flex-col gap-3">
        <div className="flex flex-wrap items-center gap-1.5">
          <span className="text-xs text-muted-foreground">关联证据：</span>
          {bindings.map((b, idx) => {
            const selected = b.id === selectedId;
            return (
              <button
                key={b.id}
                type="button"
                onClick={() => setSelectedId(b.id)}
                className={cn(
                  "inline-flex max-w-full items-center gap-1.5 rounded-md px-2.5 py-1 text-xs transition-colors",
                  selected
                    ? "bg-primary/12 font-medium text-foreground ring-1 ring-primary/40"
                    : "bg-muted/50 text-muted-foreground hover:bg-muted",
                )}
              >
                <span className="font-mono text-[11px] opacity-80">
                  #{idx + 1} {ROLE_LABELS[b.role] ?? b.role}
                </span>
                <span className="font-mono">{b.snapshot.method}</span>
                <span className="max-w-[16rem] truncate font-mono">{b.snapshot.url}</span>
                <span className="font-mono text-[11px] opacity-80">{b.snapshot.status}</span>
              </button>
            );
          })}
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
                step="4"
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
                step="5"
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
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-1.5">
            <Badge variant="secondary" className="gap-1 text-[11px]">
              <SparklesIcon className="size-3" /> 自动匹配抓包
            </Badge>
            {autoMatched.map((m, idx) => {
              const selected = m.traffic_id === activeAuto.traffic_id;
              return (
                <button
                  key={m.traffic_id}
                  type="button"
                  onClick={() => setSelectedId(m.traffic_id)}
                  className={cn(
                    "inline-flex max-w-full items-center gap-1.5 rounded-md px-2.5 py-1 text-xs transition-colors",
                    selected
                      ? "bg-primary/12 font-medium text-foreground ring-1 ring-primary/40"
                      : "bg-muted/50 text-muted-foreground hover:bg-muted",
                  )}
                >
                  <span className="font-mono text-[11px] opacity-80">#{idx + 1}</span>
                  <span className="font-mono">{m.method}</span>
                  <span className="max-w-[16rem] truncate font-mono">{m.url}</span>
                  <span className="font-mono text-[11px] opacity-80">{m.status}</span>
                </button>
              );
            })}
          </div>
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
        {activeAuto.match_reason && (
          <p className="text-xs text-muted-foreground">匹配依据：{activeAuto.match_reason}</p>
        )}
        <div className="grid gap-6 xl:grid-cols-2">
          <div className="min-w-0 xl:border-r xl:border-border/60 xl:pr-6">
            <TrafficPacketPanel
              step="4"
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
              step="5"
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
    <Card className="overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b bg-muted/25 px-5 py-3">
        <button type="button" onClick={onToggle} className="flex min-w-0 flex-1 items-center gap-2.5 text-left">
          {open ? (
            <ChevronDownIcon className="size-4 shrink-0 text-muted-foreground" />
          ) : (
            <ChevronRightIcon className="size-4 shrink-0 text-muted-foreground" />
          )}
          <span className="font-mono text-xs text-muted-foreground">#{index + 1}</span>
          <StatusBadge domain="severity" value={finding.severity} dot />
          <span className="truncate font-semibold text-sm">{title}</span>
          {finding.vulnclass && finding.vulnclass !== finding.name && (
            <Badge variant="secondary" className="hidden font-mono text-[11px] sm:inline-flex">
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
        <CardContent className="divide-y divide-border/70 p-0">
          {/* 1. 漏洞名称（纵向全宽展示） */}
          <div className="flex flex-col gap-2.5 px-5 py-4">
            <SectionLabel
              step="1"
              icon={<ShieldAlertIcon className="size-3.5" />}
              title="漏洞名称"
              extra={
                <span className="text-[11px] text-muted-foreground">
                  发现于 {new Date(finding.ts).toLocaleString("zh-CN")}
                </span>
              }
            />
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-sm text-foreground">{title}</span>
              <StatusBadge domain="severity" value={finding.severity} dot />
              <StatusBadge domain="finding" value={finding.status} dot />
              {finding.vulnclass && (
                <code className="rounded bg-muted px-1.5 py-0.5 font-mono text-xs text-muted-foreground">
                  {finding.vulnclass}
                </code>
              )}
            </div>
            {finding.summary && (
              <p className="rounded-md bg-muted/30 px-3.5 py-2.5 whitespace-pre-wrap text-xs leading-relaxed text-foreground/85">
                {finding.summary}
              </p>
            )}
          </div>

          {/* 2. 资产地址（纵向全宽展示） */}
          <div className="flex flex-col gap-2.5 px-5 py-4">
            <SectionLabel
              step="2"
              icon={<GlobeIcon className="size-3.5" />}
              title="资产地址"
              extra={<span className="text-[11px] text-muted-foreground">共 {assets.length} 项</span>}
            />
            {assets.length > 0 ? (
              <div className="flex flex-wrap gap-2">
                {assets.map((item) => (
                  <div
                    key={item.key}
                    className="inline-flex max-w-full items-center gap-1.5 rounded-md border border-border/50 bg-muted/40 px-2.5 py-1 text-xs"
                  >
                    <span className="rounded bg-background px-1.5 py-0.5 font-mono text-[10px] uppercase text-muted-foreground">
                      {item.kind}
                    </span>
                    <code className="max-w-[36rem] truncate font-mono" title={item.value}>
                      {item.value}
                    </code>
                    <CopyButton
                      text={item.value}
                      label=""
                      size="icon-xs"
                      successMessage="已复制资产地址"
                      variant="ghost"
                      className="size-5"
                    />
                  </div>
                ))}
              </div>
            ) : (
              <p className="text-xs text-muted-foreground">暂未关联具体资产地址</p>
            )}
          </div>

          {/* 3. PoC 验证（可复现 cURL 指令） */}
          <div className="flex flex-col gap-3 px-5 py-4">
            <SectionLabel
              step="3"
              icon={<TerminalIcon className="size-3.5" />}
              title="PoC 验证"
              extra={
                <div className="flex flex-wrap items-center gap-1.5">
                  {fid && finding.evidence.trim() && !finding.inherited && (
                    <Button
                      type="button"
                      size="xs"
                      variant="outline"
                      disabled={aiGenerating}
                      onClick={() => void generateAiPocCurl(usingAiSteps)}
                    >
                      {usingAiSteps ? (
                        <RefreshCwIcon className={cn("size-3", aiGenerating && "animate-spin")} />
                      ) : (
                        <SparklesIcon className="size-3" />
                      )}
                      {aiGenerating ? "AI 推理中…" : usingAiSteps ? "重新生成" : "AI 推理生成"}
                    </Button>
                  )}
                  {allCurlScript && (
                    <CopyButton
                      text={allCurlScript}
                      label="复制全部 cURL"
                      successMessage="已复制全部 cURL 指令"
                      variant="ghost"
                      size="xs"
                      className="h-6 px-2 text-xs"
                    />
                  )}
                  {(parsedPoc.steps.length > 0 || usingAiSteps) && (
                    <Button
                      type="button"
                      size="xs"
                      variant="ghost"
                      onClick={() => setShowRawPoc((v) => !v)}
                    >
                      {showRawPoc ? "cURL 复现" : "原始文本"}
                    </Button>
                  )}
                  {detailedReport.trim() && (
                    <Button
                      type="button"
                      size="xs"
                      variant="ghost"
                      onClick={() => setShowMarkdownReport((v) => !v)}
                    >
                      {showMarkdownReport ? "收起详细报告" : "详细分析报告"}
                    </Button>
                  )}
                  {finding.evidence.trim() && (
                    <CopyButton
                      text={finding.evidence}
                      label="复制原文"
                      successMessage="已复制 PoC 原文"
                      variant="ghost"
                      size="xs"
                      className="h-6 px-2 text-xs"
                    />
                  )}
                </div>
              }
            />

            {!finding.evidence.trim() ? (
              <p className="text-xs text-muted-foreground">暂无 PoC 验证输出记录。</p>
            ) : showRawPoc ? (
              <pre className="max-h-72 overflow-auto rounded-md bg-muted/50 px-3 py-2.5 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap">
                {parsedPoc.rawText}
              </pre>
            ) : (
              <div className="flex flex-col gap-2.5">
                {(usingAiSteps || parsedPoc.preconditions.length > 0) && (
                  <div className="flex flex-wrap items-center gap-1.5">
                    {usingAiSteps && (
                      <Badge variant="secondary" className="gap-1 text-[11px]">
                        <SparklesIcon className="size-3" />
                        AI 推理{aiPocCurl?.model ? ` · ${aiPocCurl.model}` : ""}
                      </Badge>
                    )}
                    {parsedPoc.preconditions.map((pre) => (
                      <code key={pre} className="rounded bg-muted/60 px-2 py-0.5 font-mono text-[11px] text-muted-foreground">
                        {pre}
                      </code>
                    ))}
                  </div>
                )}
                <ol className="flex flex-col gap-2">
                  {displaySteps.map((st) => (
                    <li
                      key={`${st.index}-${st.curl.slice(0, 32)}`}
                      className="flex items-start gap-2.5 rounded-md border border-border/50 bg-muted/35 px-3 py-2.5"
                    >
                      <span className="mt-0.5 shrink-0 font-mono text-[11px] font-semibold text-primary">
                        {String(st.index + 1).padStart(2, "0")}
                      </span>
                      <div className="flex min-w-0 flex-1 flex-col gap-1.5">
                        <div className="flex items-start justify-between gap-2">
                          <code className="break-all font-mono text-xs leading-relaxed whitespace-pre-wrap text-foreground">
                            {st.curl}
                          </code>
                          {st.converted && (
                            <CopyButton
                              text={st.curl}
                              label="复制"
                              size="xs"
                              successMessage="已复制 cURL 指令"
                              variant="ghost"
                              className="h-6 shrink-0 px-2 text-[11px]"
                            />
                          )}
                        </div>
                        {st.note && (
                          <div className="text-[11px] text-muted-foreground">说明：{st.note}</div>
                        )}
                        {!usingAiSteps && st.converted && st.sourceAction.trim() !== st.curl.trim() && (
                          <div className="break-all font-mono text-[11px] leading-relaxed text-muted-foreground/85">
                            原语：{st.sourceAction.replaceAll("\n", " ")}
                          </div>
                        )}
                        {st.result && (
                          <div className="flex items-start gap-1.5 text-xs text-muted-foreground">
                            <span className="shrink-0 font-mono text-emerald-600 dark:text-emerald-400">→</span>
                            <span className="break-words whitespace-pre-wrap">{st.result}</span>
                          </div>
                        )}
                      </div>
                    </li>
                  ))}
                </ol>
                {parsedPoc.notes.length > 0 && (
                  <div className="text-[11px] text-muted-foreground">{parsedPoc.notes.join(" · ")}</div>
                )}
              </div>
            )}

            {showMarkdownReport && detailedReport.trim() && (
              <div className="mt-1 rounded-md bg-muted/25 p-3">
                <div className="mb-2 flex items-center justify-between">
                  <span className="font-medium text-xs text-muted-foreground">详细分析报告</span>
                  <CopyButton
                    text={detailedReport}
                    successMessage="已复制详细报告"
                    variant="ghost"
                    size="xs"
                    className="h-6 px-2 text-xs"
                  />
                </div>
                <Markdown text={detailedReport} />
              </div>
            )}
          </div>

          {/* 4. 真实请求 & 5. 响应 */}
          <div className="px-5 py-4">{trafficBlock}</div>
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
              <span>按「漏洞名称 · 资产地址 · PoC 验证 · 真实请求 · 响应」结构化呈现</span>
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
