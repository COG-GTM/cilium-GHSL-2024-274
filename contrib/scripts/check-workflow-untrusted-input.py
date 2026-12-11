#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium

# check-workflow-untrusted-input.py audits privileged GitHub workflows
# (pull_request_target, workflow_run, issue_comment, workflow_call, ...) for:
#
#   1. ${{ }} expressions in `run:` scripts that expand attacker-controlled
#      values (PR title/body/branch, workflow_run head data, reusable workflow
#      inputs), directly or through env vars and step outputs derived from
#      them. Such values must be passed via `env:` and used as "$VAR".
#   2. Code execution from an untrusted (PR / fork head) checkout: `run:`
#      steps that execute scripts or `make` from inside the untrusted tree,
#      local actions used after the workspace root was replaced by it, and
#      untrusted checkouts that persist credentials.
#
# Usage: check-workflow-untrusted-input.py [workflow-dir-or-file ...]

import glob
import os
import re
import sys

import yaml

PRIVILEGED_TRIGGERS = {
    "pull_request_target",
    "workflow_run",
    "workflow_call",
    "issue_comment",
    "issues",
    "discussion",
    "discussion_comment",
    "pull_request_review",
    "pull_request_review_comment",
}

EXPR = re.compile(r"\$\{\{(.*?)\}\}", re.S)

UNTRUSTED = re.compile(
    r"github\.event\.pull_request\.(title|body|head\.(ref|label|repo))"
    r"|github\.event\.(issue|comment|review|review_comment|discussion)\.(title|body)"
    r"|github\.event\.workflow_run\.(head_branch|head_commit|display_title|head_repository|pull_requests)"
    r"|github\.event\.head_commit\.(message|author)"
    r"|github\.event\.commits"
    r"|github\.head_ref"
    r"|\b(github\.event\.)?inputs\."
)

# Refs pointing at attacker-controlled code, per privileged trigger.
UNTRUSTED_REFS = {
    "pull_request_target": r"github\.event\.pull_request\.head\.|github\.head_ref|refs/pull/",
    "workflow_run": r"github\.event\.workflow_run\.head_",
}

ENV_REF = re.compile(r"\benv\.([A-Za-z_][A-Za-z0-9_-]*)")
STEP_REF = re.compile(r"\bsteps\.([A-Za-z_][A-Za-z0-9_-]*)\.outputs\b")

# Commands that execute code from the current directory.
EXEC_FROM_CWD = re.compile(
    r"(^|[;&|(`]|\$\()\s*(\./|(bash|sh|source|\.|python3?|node)\s+(?![-/$\"])[\w.])"
    r"|(^|[;&|(`]|\$\()\s*make\b(?![^\n]*\s-C\s+(\.\./|/|\"?\$))"
    r"|\bgo\s+(run|generate)\b",
    re.M,
)


def _exprs(value):
    if isinstance(value, dict):
        return [e for v in value.values() for e in _exprs(v)]
    if isinstance(value, list):
        return [e for v in value for e in _exprs(v)]
    if isinstance(value, str):
        return EXPR.findall(value)
    return []


def _matches(exprs, pattern, env, steps):
    for e in exprs:
        if pattern.search(e):
            return True
        if any(name in env for name in ENV_REF.findall(e)):
            return True
        if any(name in steps for name in STEP_REF.findall(e)):
            return True
    return False


def _tainted_env(env, pattern, inherited, steps):
    tainted = set(inherited)
    for name, value in (env or {}).items():
        if _matches(_exprs(value), pattern, tainted, steps):
            tainted.add(name)
    return tainted


def _inside(workdir, path):
    workdir = os.path.normpath(workdir or ".")
    path = os.path.normpath(path or ".")
    if path == ".":
        return not workdir.startswith("..") and not os.path.isabs(workdir)
    return workdir == path or workdir.startswith(path + os.sep)


def check_workflow(doc):
    """Return a list of (job, step, message) problems found in a parsed workflow."""
    problems = []
    if not isinstance(doc, dict):
        return problems
    on = doc.get("on", doc.get(True, {}))
    triggers = set(on) if isinstance(on, (dict, list)) else {on}
    if not triggers & PRIVILEGED_TRIGGERS:
        return problems

    ref_sources = [UNTRUSTED_REFS[t] for t in sorted(triggers) if t in UNTRUSTED_REFS]
    UNTRUSTED_REF = re.compile("|".join(ref_sources) if ref_sources else r"(?!x)x")

    wf_env = doc.get("env") or {}
    wf_taint = _tainted_env(wf_env, UNTRUSTED, set(), set())
    wf_ref = _tainted_env(wf_env, UNTRUSTED_REF, set(), set())

    for job_id, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        job_taint = _tainted_env(job.get("env"), UNTRUSTED, wf_taint, set())
        job_ref = _tainted_env(job.get("env"), UNTRUSTED_REF, wf_ref, set())
        tainted_steps, ref_steps = set(), set()
        untrusted_paths = []
        job_default_wd = ((job.get("defaults") or {}).get("run") or {}).get(
            "working-directory"
        )

        for idx, step in enumerate(job.get("steps") or []):
            if not isinstance(step, dict):
                continue
            name = step.get("name") or step.get("id") or "#%d" % idx
            step_taint = _tainted_env(step.get("env"), UNTRUSTED, job_taint, tainted_steps)
            step_ref = _tainted_env(step.get("env"), UNTRUSTED_REF, job_ref, ref_steps)
            run = step.get("run")
            uses = step.get("uses") or ""
            with_ = step.get("with") or {}

            if isinstance(run, str):
                for e in EXPR.findall(run):
                    if _matches([e], UNTRUSTED, step_taint, tainted_steps):
                        problems.append(
                            (job_id, name, "untrusted expression in run: ${{%s}}" % e)
                        )
                workdir = step.get("working-directory", job_default_wd)
                if any(_inside(workdir, p) for p in untrusted_paths) and EXEC_FROM_CWD.search(run):
                    problems.append(
                        (job_id, name, "run step executes code from an untrusted checkout")
                    )

            if uses.startswith("./") and "." in untrusted_paths:
                problems.append(
                    (job_id, name, "local action used after an untrusted checkout of the workspace root")
                )

            if uses.startswith("actions/checkout@"):
                ref_exprs = _exprs(with_.get("ref", ""))
                if _matches(ref_exprs, UNTRUSTED_REF, step_ref, ref_steps):
                    path = os.path.normpath(with_.get("path") or ".")
                    untrusted_paths.append(path)
                    if str(with_.get("persist-credentials", "true")).lower() != "false":
                        problems.append(
                            (job_id, name, "untrusted checkout must set persist-credentials: false")
                        )

            step_exprs = _exprs(run) + _exprs(with_) + _exprs(step.get("env"))
            if step.get("id"):
                if step_taint or _matches(step_exprs, UNTRUSTED, set(), tainted_steps):
                    tainted_steps.add(step["id"])
                if step_ref or _matches(step_exprs, UNTRUSTED_REF, set(), ref_steps):
                    ref_steps.add(step["id"])
    return problems


def main(args):
    paths = args or [".github/workflows"]
    files = []
    for p in paths:
        if os.path.isdir(p):
            files += sorted(glob.glob(os.path.join(p, "*.yaml")) + glob.glob(os.path.join(p, "*.yml")))
        else:
            files.append(p)
    failed = False
    for f in files:
        with open(f) as fh:
            doc = yaml.load(fh, Loader=yaml.BaseLoader)
        for job, step, msg in check_workflow(doc):
            failed = True
            print("%s: job %r step %r: %s" % (f, job, step, msg))
    if failed:
        print(
            "\nPass untrusted values to run steps through `env:` and reference them as\n"
            "quoted shell variables, and never execute code from an untrusted checkout\n"
            "in a privileged workflow."
        )
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
