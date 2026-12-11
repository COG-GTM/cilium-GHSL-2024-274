#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright Authors of Cilium

import importlib.util
import os
import unittest

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
_spec = importlib.util.spec_from_file_location(
    "check_workflow_untrusted_input",
    os.path.join(HERE, "check-workflow-untrusted-input.py"),
)
checker = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(checker)


def problems(text):
    return [p[2] for p in checker.check_workflow(yaml.load(text, Loader=yaml.BaseLoader))]


class TestUntrustedExpressions(unittest.TestCase):
    def test_env_reinterpolated_in_run(self):
        out = problems("""
on: pull_request_target
jobs:
  j:
    steps:
      - name: push
        env:
          ref: ${{ github.event.pull_request.head.ref }}
          APP_TOKEN: ${{ steps.t.outputs.token }}
        run: git push "https://x:$APP_TOKEN@github.com/o/r.git" HEAD:${{ env.ref }}
""")
        self.assertEqual(out, ["untrusted expression in run: ${{ env.ref }}"])

    def test_env_used_as_shell_variable(self):
        self.assertEqual(problems("""
on: pull_request_target
jobs:
  j:
    steps:
      - name: push
        env:
          ref: ${{ github.event.pull_request.head.ref }}
        run: git push origin "HEAD:${ref}"
"""), [])

    def test_step_output_derived_from_reusable_input(self):
        out = problems("""
on:
  workflow_call:
    inputs:
      pr-body: {type: string}
jobs:
  j:
    env:
      body: ${{ inputs.pr-body }}
    steps:
      - name: sanitize
        id: pre
        uses: actions/github-script@v7
        with:
          script: return process.env.body.replace(/$/g, '')
      - name: use
        run: echo "${{ steps.pre.outputs.result }}" | grep -Eo '[0-9]+'
      - name: safe
        env:
          PRS: ${{ steps.pre.outputs.result }}
        run: for pr in $PRS; do echo "$pr"; done
""")
        self.assertEqual(out, ["untrusted expression in run: ${{ steps.pre.outputs.result }}"])

    def test_workflow_run_head_branch_inline(self):
        out = problems("""
on:
  workflow_run: {workflows: [x], types: [completed]}
jobs:
  j:
    steps:
      - name: ref
        run: echo ref="${{ github.event.workflow_run.head_branch }}" >> $GITHUB_OUTPUT
""")
        self.assertEqual(len(out), 1)

    def test_unprivileged_workflow_ignored(self):
        self.assertEqual(problems("""
on: pull_request
jobs:
  j:
    steps:
      - name: echo
        run: echo "${{ github.event.pull_request.title }}"
"""), [])


class TestUntrustedCheckout(unittest.TestCase):
    FORK_CHECKOUT = """
on:
  workflow_run: {workflows: [x], types: [completed]}
jobs:
  j:
    steps:
      - name: trusted
        uses: actions/checkout@v4
        with:
          persist-credentials: false
      - name: get-ref
        id: get-ref
        env:
          HEAD_SHA: ${{ github.event.workflow_run.head_sha }}
        run: echo "ref=${HEAD_SHA}" >> "$GITHUB_OUTPUT"
      - name: fork
        uses: actions/checkout@v4
        with:
          persist-credentials: false
          ref: ${{ steps.get-ref.outputs.ref }}
%s
"""

    def test_fork_code_executed(self):
        out = problems(self.FORK_CHECKOUT % """
      - name: version
        run: echo "v=$(./contrib/scripts/print-chart-version.sh)"
      - name: local action
        uses: ./.github/actions/foo
""")
        self.assertEqual(out, [
            "run step executes code from an untrusted checkout",
            "local action used after an untrusted checkout of the workspace root",
        ])

    def test_fork_tree_as_data_only(self):
        out = problems((self.FORK_CHECKOUT % """
      - name: version
        working-directory: untrusted
        run: v="$("${GITHUB_WORKSPACE}/contrib/scripts/print-chart-version.sh")"
      - name: local action
        uses: ./.github/actions/foo
""").replace("ref: ${{ steps.get-ref.outputs.ref }}",
             "ref: ${{ steps.get-ref.outputs.ref }}\n          path: untrusted"))
        self.assertEqual(out, [])

    def test_fork_make_in_untrusted_dir(self):
        out = problems((self.FORK_CHECKOUT % """
      - name: build
        working-directory: untrusted
        run: make build
""").replace("ref: ${{ steps.get-ref.outputs.ref }}",
             "ref: ${{ steps.get-ref.outputs.ref }}\n          path: untrusted"))
        self.assertEqual(out, ["run step executes code from an untrusted checkout"])


class TestRepositoryWorkflows(unittest.TestCase):
    def test_repository_workflows_are_clean(self):
        workflows = os.path.join(HERE, "..", "..", ".github", "workflows")
        self.assertEqual(checker.main([workflows]), 0)


if __name__ == "__main__":
    unittest.main()
