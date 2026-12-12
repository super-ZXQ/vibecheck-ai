"use client";

import Link from "next/link";
import { useEffect, useState } from "react";

import { getScanResult, getTaskStatus } from "@/lib/api";
import {
  compareBlockers,
  isLocalUpload,
  issueKey,
  readComparisonTaskId,
  recheckHref,
  sameCheckSource,
} from "@/lib/recheck";
import type { ReleaseAssessment, ReleaseIssue, RepairPlan, TaskStatusResponse } from "@/lib/types";

interface Props {
  task: TaskStatusResponse;
  assessment?: ReleaseAssessment;
  repairPlan: RepairPlan | null;
  openRepairGroup: (groupId: string) => void;
}

const VERDICTS = {
  blocked: ["阻断上线", "verdict-blocked"],
  review_required: ["待人工核查", "verdict-warning"],
  no_blockers_found: ["未发现上线阻断", "verdict-pass"],
} as const;

function issueTitle(issue: ReleaseIssue): string {
  switch (issue.rule_id) {
    case "D006_DOCKER_MISSING_FROM": return "Dockerfile 缺少有效的 FROM";
    case "D010_INVALID_DEPLOYMENT_CONFIG": return "部署配置无法解析";
    case "D001_PRODUCTION_START": return "未找到生产启动方式";
    case "R005_PRIVATE_KEY": return "私钥材料";
    default: return issue.rule_name;
  }
}

function nextStep(issue: ReleaseIssue, blocking: boolean): string {
  switch (issue.rule_id) {
    case "D006_DOCKER_MISSING_FROM":
      return "补充有效的 FROM 并固定基础镜像版本。确认容器镜像构建成功后复检。";
    case "D010_INVALID_DEPLOYMENT_CONFIG":
      return "修正该文件的语法或文件结构。用项目对应的配置工具校验后复检。";
    case "D001_PRODUCTION_START":
      return "确认生产启动命令，并写入项目配置与部署文档。在干净环境中按文档验证启动。";
    case "R005_PRIVATE_KEY":
      return blocking
        ? "轮换对应的私钥并从仓库移除。确认旧密钥已撤销后复检。"
        : "检查标记所在文件，确认是否包含样例或受密码保护的密钥。确认属于真实凭据后，轮换并移除。";
    default:
      return blocking
        ? "确认凭据用途，撤销或轮换并从仓库移除。修复后复检。"
        : "检查文件和扫描结果中的规则说明，确认是否影响生产环境。";
  }
}

function IssueLocation({ issue }: { issue: ReleaseIssue }) {
  return (
    <span className="release-location">
      <code>{issue.file_path}</code>
      {issue.line_start !== null && ` 第 ${issue.line_start} 行`}
      {issue.count > 1 && ` · ${issue.count} 处`}
    </span>
  );
}

export function ReleaseReadiness({ task, assessment, repairPlan, openRepairGroup }: Props) {
  const [verdict, verdictClass] = assessment ? VERDICTS[assessment.status] : ["待重新检测", "verdict-warning"];
  const blockers = assessment?.blockers.slice(0, 3) ?? [];
  const reviews = assessment?.review_items.slice(0, 3 - blockers.length) ?? [];
  const priorities = [
    ...blockers.map((issue) => ({ issue, blocking: true })),
    ...reviews.map((issue) => ({ issue, blocking: false })),
  ];

  return (
    <section className="card release-card" aria-labelledby="release-heading">
      <div className="release-header">
        <div>
          <h2 id="release-heading">上线判定</h2>
          <span className={`release-verdict ${verdictClass}`}>{verdict}</span>
        </div>
        <Link href={recheckHref(task, Boolean(assessment))} className="btn btn-primary btn-sm">
          {assessment ? "复检并对比" : "重新检测"}
        </Link>
      </div>
      {assessment ? (
        <>
          <p className="release-meta">
            已确认阻断 {assessment.blocker_count} 项 · 待核查 {assessment.review_count} 项
          </p>
          {!assessment.coverage_complete && (
            <p className="release-meta">扫描覆盖不完整。请检查被跳过的文件和扫描错误。</p>
          )}
          {assessment.status === "no_blockers_found" && (
            <p className="release-meta">结论限于本次静态扫描。实际部署仍需验证构建和运行。</p>
          )}
        </>
      ) : (
        <p className="release-meta">本报告缺少上线判定数据，重新检测后可查看。</p>
      )}

      {priorities.length > 0 && (
        <div className="release-priorities">
          <h3>优先处理</h3>
          <ol>
            {priorities.map(({ issue, blocking }) => {
              const group = repairPlan?.repair_groups.find((candidate) =>
                candidate.blocking === blocking &&
                candidate.related_rule_ids.includes(issue.rule_id) &&
                candidate.related_files.includes(issue.file_path),
              );
              return (
                <li key={`${issueKey(issue)}:${blocking}`}>
                  <div className="release-issue-title">
                    <span className={`severity-badge ${blocking ? "severity-critical" : "severity-medium"}`}>
                      {blocking ? "阻断" : "待核查"}
                    </span>
                    <strong>{issueTitle(issue)}</strong>
                  </div>
                  <IssueLocation issue={issue} />
                  <p>{nextStep(issue, blocking)}</p>
                  {group && (
                    <button className="btn btn-secondary btn-sm" type="button" onClick={() => openRepairGroup(group.group_id)}>
                      查看修复步骤
                    </button>
                  )}
                </li>
              );
            })}
          </ol>
        </div>
      )}

      <RecheckComparison task={task} assessment={assessment} />
    </section>
  );
}

type Comparison = ReturnType<typeof compareBlockers> | string | null;

function RecheckComparison({ task, assessment }: Pick<Props, "task" | "assessment">) {
  const [comparison, setComparison] = useState<Comparison>(null);

  useEffect(() => {
    const baseline = readComparisonTaskId(new URLSearchParams(window.location.search));
    if (!baseline || baseline === task.task_id.toLowerCase()) return;

    if (!assessment) {
      setComparison("本次报告缺少上线判定数据，无法生成对比。");
      return;
    }

    const controller = new AbortController();
    const { signal } = controller;
    setComparison("正在读取上次报告…");

    async function loadPrevious(previousId: string, current: ReleaseAssessment) {
      try {
        const previousTask = await getTaskStatus(previousId, signal);
        if (signal.aborted) return;
        if (!sameCheckSource(task, previousTask)) {
          setComparison("两次检测来源不一致，请提交修复后的同一个项目。");
          return;
        }

        const previous = (await getScanResult(previousId, signal)).release_assessment;
        if (signal.aborted) return;
        if (!previous || previous.policy_version !== current.policy_version) {
          setComparison("两份报告的上线判定口径不同，需使用同一版本重新检测后对比。");
          return;
        }
        if (!previous.coverage_complete || !current.coverage_complete ||
            previous.blockers_truncated || current.blockers_truncated) {
          setComparison("报告覆盖不完整或阻断明细已截断，无法确认哪些阻断已解决。");
          return;
        }
        setComparison(compareBlockers(previous.blockers, current.blockers));
      } catch {
        if (!signal.aborted) setComparison("无法读取上次报告。请在原浏览器打开有效的报告后发起复检。");
      }
    }

    void loadPrevious(baseline, assessment);
    return () => controller.abort();
  }, [assessment, task]);

  if (comparison === null) return null;
  return (
    <div className="release-comparison" aria-live="polite">
      <h3>复检对比</h3>
      {typeof comparison === "string" ? (
        <p className="release-meta">{comparison}</p>
      ) : (
        <>
          <p className="release-meta">
            按规则和文件对比已确认的阻断项。{isLocalUpload(task) && "本地文件由你选择作为同一项目的前后版本。"}
          </p>
          <details>
            <summary>
              已解决 {comparison.resolved.length} · 仍存在 {comparison.remaining.length} · 新增 {comparison.added.length}
            </summary>
            {([
              ["已解决", comparison.resolved],
              ["仍存在", comparison.remaining],
              ["新增", comparison.added],
            ] as const).map(([label, issues]) => issues.length > 0 && (
              <div key={label} className="release-diff-group">
                <h4>{label}</h4>
                <ul>
                  {issues.map((issue) => (
                    <li key={issueKey(issue)}><strong>{issueTitle(issue)}</strong> <IssueLocation issue={issue} /></li>
                  ))}
                </ul>
              </div>
            ))}
          </details>
        </>
      )}
    </div>
  );
}
