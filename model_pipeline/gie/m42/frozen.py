"""sha256 of the live, research and agent/storage files this study reads or must never touch (state at main 4c5b209). The runner checks them BEFORE and AFTER a run and a
test fails if any differs. If one is changed later by an approved change, regenerate this table and the results together."""
from __future__ import annotations

import hashlib
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
FROZEN = {
    "detection/rules.py": "e6cbb23ef2671aab6c6e20925faa72032e5c10542e5118291238039eb2737685",
    "detection/behavioral/anchors.py": "39b607db198bcde32bcb5c77e870d05de25a225f2a20ed765373bf339a7438f9",
    "detection/behavioral/baseline.py": "f2209eed76c263a6850dc64a68bd5d4528afd1f1c414fbe882f86ea268ecf598",
    "detection/behavioral/engine.py": "88e69438f1c4665ef61444b64b4103055294fab7741d5afb759349931a4dc908",
    "detection/behavioral/features.py": "998f41c8461cbfb5230a09f247c6c3c3fb0ccd8237b081a3e620f8cbe48257ea",
    "detectors/mitre_gap_detectors.py": "fe2746652852d25cde6dfbf378359a2670c5de67fe1905bb2b958352a24c44cd",
    "detectors/lolbin_detector.py": "9d8ef1a1aea3df3b70817e5147e856855b68214ecdd904df00776ad3eb6f641a",
    "model_pipeline/gie/live_replay.py": "7e0d1b4a9467e32d2d22a967ec01c0986f102f3e4c549e41ca9307b0108ff655",
    "model_pipeline/gie/live_replay_a.py": "13e9107619bd251eed85aa2ee19f72ecd8fbd1eb1c7c36129eb08004b9f23198",
    "model_pipeline/gie/live_replay_b.py": "31876ce32cfc4f3b955cf147c52b200ee44af1bf9bfc4533c5b9bb1d629e2518",
    "model_pipeline/gie/live_replay_c.py": "f5932d2d8cb96ff0552d80be8acdeb02a6af531bd4304c415c9917c384189dd3",
    "model_pipeline/gie/family_eval.py": "d2a5b0f0a5555db74c4cdc0c789046d0cf1a1b81b2fabc809758847f404c8e13",
    "model_pipeline/gie/capture.py": "409ea26afd87ac6cc85b3ffea2389f6fe8957c5b76079b7b394ef00059348acf",
    "model_pipeline/gie/candidates.py": "e2734f92aab1e1a645911cb5f94c18024e8dbfdee2e86b6ebea9e6dab4ce9a41",
    "model_pipeline/gie/research_eval.py": "f89cf8ffd0d9e9bbd67416745a4d5df3223cf80bc227b88d0c4c861672fb1ad0",
    "model_pipeline/gie/research_cache.py": "8535edb4a0994d511f2491a5457f47c030363af127a84fd6b164044f0293a1c1",
    "model_pipeline/gie/snn_controls.py": "a846b27bcd0bece9829647e1109cf096b3234c9e8c7f2acba5e89ae29790e16d",
    "snn/model.py": "cba05256f0c33cde1250e0b8dff7eeed42eb50bcfe79979f7a3a0f5e47d62562",
    "snn/baselines.py": "25354ecb5984b5b87258b6a385a0554cecfa24a8aa6d3e19c3c1ff6ccb2b5aa9",
    "snn/lif.py": "d80d0a5c0c7ec4081f878cfeb627ed8b7131d43a3ee9092adea120f3acc5415c",
    "inference/runtime.py": "96713de5c37c28a838a2dd000a6dd1aca4def0079b9f3009003d6450a69da1e8",
    "lanes/ghost_events.py": "89c731169245da7818cd5f8f03a7be8b632e598671d37ecf0c925d9dc5704e8b",
    "pipeline/server_v2.py": "c2e4f85c6601ff800ac5d7bdc4674df9e16b21e100ba0f394ed7c829ab4f66bf",
    "db/event_shipper.py": "1f859b7b5f2e6c1a43259235da1a5d99539b582c842f4ce51fd6a4b64fc1c762",
    "agent/sender/src/mapper.rs": "cca6a54ebd64dd0e649c42a012a335af76b790597c6024078d1aea76ba288b95",
    "agent/ebpf/src/ghost_agent.bpf.c": "0c95dcb2661e37a06dc0ca9565fda1ebb0b29e4e5aad6f789363402ab3ec2700",
}


def hashes():
    out = {}
    for rel in FROZEN:
        with open(os.path.join(ROOT, rel), "rb") as fh:
            out[rel] = hashlib.sha256(fh.read()).hexdigest()
    return out


def check():
    """-> list of paths whose content differs from the recorded hash (empty = unchanged)."""
    now = hashes()
    return [rel for rel, want in FROZEN.items() if now[rel] != want]
