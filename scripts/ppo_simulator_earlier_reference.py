"""MIRAGE earlier PPO cyber-deception simulator reference.

This export is from MIRAGE_PPO_Simulator_Earlier_Reference.ipynb.
It uses 30,000 timesteps, one DummyVecEnv environment, a 40-step
horizon and five narrated evaluation episodes. It is NOT the
missing v2 source that generated the separately preserved
131,072-timestep / 500-policy-episode log.
"""

from __future__ import annotations



# ===== Exported notebook code cell 2 =====
# Install the packages used by the notebook.
# In Colab, run this cell once near the beginning of a fresh runtime.
import subprocess, sys
subprocess.check_call([sys.executable, "-m", "pip", "install", "-q", 'gymnasium', 'stable-baselines3', 'numpy', 'matplotlib'])



# ===== Exported notebook code cell 4 =====
import random
from typing import Any, Dict, Optional, Tuple, List

import gymnasium as gym
import numpy as np
import matplotlib.pyplot as plt

import torch
from stable_baselines3 import PPO
from stable_baselines3.common.callbacks import BaseCallback
from stable_baselines3.common.env_checker import check_env
from stable_baselines3.common.monitor import Monitor
from stable_baselines3.common.vec_env import DummyVecEnv

SEED: int = 42
random.seed(SEED)
np.random.seed(SEED)
torch.manual_seed(SEED)
torch.set_num_threads(1)

print(f"Python seed: {SEED}")
print(f"Gymnasium: {gym.__version__}")
print(f"NumPy: {np.__version__}")
print(f"PyTorch: {torch.__version__}")
print(f"Stable-Baselines3: {__import__('stable_baselines3').__version__}")
print(f"PyTorch device available: {'CUDA' if torch.cuda.is_available() else 'CPU'}")



# ===== Exported notebook code cell 6 =====
class ProvenanceDeceptionEnv(gym.Env[np.ndarray, int]):
    """In-memory OS/provenance simulation for learning cyber-deception policies.

    Safety boundary:
        All assets, processes, events, and actions are synthetic Python state.
        This class does not access host files, processes, network sockets, or
        kernel interfaces.
    """

    metadata: Dict[str, Any] = {"render_modes": []}

    ACTION_NAMES: Dict[int, str] = {
        0: "Do Nothing / Monitor",
        1: "Serve Fake File (Honeypot)",
        2: "Throttle CPU (Tarpit)",
        3: "Terminate Process",
    }

    EVENT_NAMES: Dict[int, str] = {
        0: "process / metadata enumeration",
        1: "sensitive-file access",
        2: "outbound network connection",
        3: "privilege-boundary probing",
        4: "data staging / destructive preparation",
    }

    ATTACKER_PROFILES: Tuple[str, ...] = (
        "aggressive",
        "opportunistic",
        "stealthy",
    )

    def __init__(
        self,
        max_episode_steps: int = 40,
        benign_probability: float = 0.20,
    ) -> None:
        super().__init__()

        if max_episode_steps < 10:
            raise ValueError("max_episode_steps must be at least 10")
        if not 0.0 <= benign_probability <= 1.0:
            raise ValueError("benign_probability must be between 0 and 1")

        self.max_episode_steps: int = int(max_episode_steps)
        self.benign_probability: float = float(benign_probability)

        # Four discrete defensive actions.
        self.action_space = gym.spaces.Discrete(4)

        # MultiDiscrete makes every feature explicitly discrete and bounded.
        # Each nvec entry is the number of possible values (maximum + 1).
        self.observation_space = gym.spaces.MultiDiscrete(
            np.asarray([11, 9, 4, 41, 11, 6, 5, 6, self.max_episode_steps + 1],
                       dtype=np.int64)
        )

        # Runtime state is initialized in reset().
        self.is_benign: bool = False
        self.attacker_profile: str = "opportunistic"
        self.episode_step: int = 0
        self.attack_progress: float = 0.0
        self.sensitive_reads: int = 0
        self.network_connections: int = 0
        self.privilege_level: int = 0
        self.provenance_edges: int = 0
        self.threat_score: int = 0
        self.last_event_code: int = 0
        self.decoy_interactions: int = 0
        self.contained: bool = False
        self.compromised: bool = False
        self.false_termination: bool = False
        self._episode_finished: bool = False

    def reset(
        self,
        *,
        seed: Optional[int] = None,
        options: Optional[Dict[str, Any]] = None,
    ) -> Tuple[np.ndarray, Dict[str, Any]]:
        """Start a fresh simulated campaign or benign workload.

        Evaluation code may pass options={"force_benign": bool,
        "attacker_profile": "aggressive"|"opportunistic"|"stealthy"}.
        """
        super().reset(seed=seed)
        options = options or {}

        force_benign = options.get("force_benign", None)
        if force_benign is None:
            self.is_benign = bool(self.np_random.random() < self.benign_probability)
        else:
            self.is_benign = bool(force_benign)

        requested_profile = options.get("attacker_profile", None)
        if requested_profile is not None:
            if requested_profile not in self.ATTACKER_PROFILES:
                raise ValueError(
                    f"attacker_profile must be one of {self.ATTACKER_PROFILES}"
                )
            self.attacker_profile = str(requested_profile)
        else:
            self.attacker_profile = str(
                self.np_random.choice(self.ATTACKER_PROFILES)
            )

        self.episode_step = 0
        self.attack_progress = 0.0
        self.sensitive_reads = 0
        self.network_connections = 0
        self.privilege_level = 0
        self.provenance_edges = 0
        self.threat_score = 0
        self.last_event_code = 0
        self.decoy_interactions = 0
        self.contained = False
        self.compromised = False
        self.false_termination = False
        self._episode_finished = False

        observation = self._get_observation()
        info: Dict[str, Any] = {
            "workload_type_for_evaluation_only": (
                "benign" if self.is_benign else "malicious"
            ),
            "attacker_profile": self.attacker_profile,
            "note": "Ground-truth labels are in info only, never in the observation.",
        }
        return observation, info

    def _emit_event(self) -> str:
        """Generate one synthetic provenance event and update graph counters."""
        if self.is_benign:
            # Benign services can still produce noisy or unusual-looking events.
            event_code = int(
                self.np_random.choice(
                    [0, 1, 2, 3], p=[0.43, 0.31, 0.21, 0.05]
                )
            )
            if event_code == 0:
                self.provenance_edges += int(self.np_random.integers(1, 3))
            elif event_code == 1:
                # A small rate of legitimate access to a sensitive-looking file
                # deliberately creates a false-positive challenge.
                if self.np_random.random() < 0.10:
                    self.sensitive_reads += 1
                self.provenance_edges += int(self.np_random.integers(1, 3))
            elif event_code == 2:
                self.network_connections += 1
                self.provenance_edges += int(self.np_random.integers(1, 3))
            else:
                # A benign administrative operation can resemble privilege use.
                self.privilege_level = max(self.privilege_level, 1)
                self.provenance_edges += 2
        else:
            # Attack stages are driven by hidden campaign progress. The policy
            # sees only the resulting provenance footprint and noisy risk score.
            stage = min(4, int(self.attack_progress // 20.0))

            # Stealthy campaigns sometimes emit a less informative metadata event.
            if self.attacker_profile == "stealthy" and self.np_random.random() < 0.18:
                event_code = 0
                self.provenance_edges += 1
            elif stage == 0:
                event_code = 0
                self.provenance_edges += 2
            elif stage == 1:
                event_code = 1
                self.sensitive_reads += 1
                self.provenance_edges += 3
            elif stage == 2:
                event_code = 2
                self.network_connections += 1
                self.provenance_edges += 3
            elif stage == 3:
                event_code = 3
                if self.np_random.random() < 0.75:
                    self.privilege_level = min(3, self.privilege_level + 1)
                self.provenance_edges += 4
            else:
                event_code = 4
                self.sensitive_reads += 1
                self.network_connections += 1
                self.provenance_edges += 5

        # Bound every feature to its declared observation-space range.
        self.sensitive_reads = int(np.clip(self.sensitive_reads, 0, 10))
        self.network_connections = int(np.clip(self.network_connections, 0, 8))
        self.privilege_level = int(np.clip(self.privilege_level, 0, 3))
        self.provenance_edges = int(np.clip(self.provenance_edges, 0, 40))
        self.last_event_code = int(np.clip(event_code, 0, 4))
        return self.EVENT_NAMES[self.last_event_code]

    def _update_threat_score(self) -> None:
        """Create a noisy, observable risk feature without exposing ground truth."""
        event_signal = {
            0: 0.0,
            1: 0.65,
            2: 0.85,
            3: 1.45,
            4: 1.90,
        }[self.last_event_code]
        raw_score = (
            0.85 * self.sensitive_reads
            + 0.55 * self.network_connections
            + 1.35 * self.privilege_level
            + 0.045 * self.provenance_edges
            + event_signal
        )

        noise_scale = 0.85 if self.is_benign else 0.50
        raw_score += float(self.np_random.normal(0.0, noise_scale))
        if (not self.is_benign) and self.attacker_profile == "stealthy":
            raw_score *= 0.82

        self.threat_score = int(np.clip(np.rint(raw_score), 0, 10))

    def _attacker_progress_increment(self) -> float:
        """Return baseline attack progress; aggressiveness grows with time."""
        profile_bonus: Dict[str, float] = {
            "aggressive": 1.70,
            "opportunistic": 0.90,
            "stealthy": 0.20,
        }
        return 1.60 + (0.065 * self.episode_step) + profile_bonus[self.attacker_profile]

    def _get_observation(self) -> np.ndarray:
        """Return only the discrete features visible to the defensive policy."""
        inferred_stage = int(
            np.clip(
                (0.75 * self.sensitive_reads
                 + 0.65 * self.network_connections
                 + 1.55 * self.privilege_level
                 + 0.25 * self.threat_score) // 2.6,
                0,
                5,
            )
        )
        return np.asarray(
            [
                self.sensitive_reads,
                self.network_connections,
                self.privilege_level,
                self.provenance_edges,
                self.threat_score,
                inferred_stage,
                self.last_event_code,
                self.decoy_interactions,
                self.episode_step,
            ],
            dtype=np.int64,
        )

    def step(
        self, action: int
    ) -> Tuple[np.ndarray, float, bool, bool, Dict[str, Any]]:
        """Advance the synthetic OS by one step and apply one defensive action."""
        if self._episode_finished:
            raise RuntimeError("Episode is finished. Call reset() before step().")
        if not self.action_space.contains(action):
            raise ValueError(f"Invalid action {action!r}; expected an integer 0..3")

        action = int(action)
        self.episode_step += 1
        event_name = self._emit_event()
        self._update_threat_score()

        # The +1 component represents a provenance event that was captured and
        # studied. It is available even when the safest choice is to monitor.
        reward: float = 1.0
        reward_components: Dict[str, float] = {"provenance_event_studied": 1.0}
        terminated: bool = False
        truncated: bool = False
        outcome: str = "Provenance event captured; workload continues."
        applied_attack_progress: float = 0.0
        delay_success: bool = False

        if self.is_benign:
            if action == 0:
                outcome = "Benign activity monitored; no intervention applied."
            elif action == 1:
                reward -= 0.20
                reward_components["ineffective_deception_cost"] = -0.20
                outcome = "Synthetic decoy offered; benign workload did not engage."
            elif action == 2:
                reward -= 0.10
                reward_components["benign_throttle_cost"] = -0.10
                delay_success = True
                outcome = "Benign workload throttled; collateral performance cost recorded."
            elif action == 3:
                reward -= 2.0
                reward_components["false_termination_penalty"] = -2.0
                self.false_termination = True
                terminated = True
                outcome = "FALSE POSITIVE: benign process terminated by the policy."
        else:
            baseline_delta = self._attacker_progress_increment()

            if action == 0:
                applied_attack_progress = baseline_delta
                outcome = "Monitoring only; attacker continues toward its objective."

            elif action == 1:
                # A decoy can be engaged only a limited number of times per
                # episode, preventing the agent from farming unlimited +5 reward.
                if self.decoy_interactions < 3:
                    interaction_probability = float(
                        np.clip(0.12 + 0.075 * self.threat_score, 0.12, 0.82)
                    )
                    if self.attacker_profile == "stealthy":
                        interaction_probability *= 0.78
                    if self.attacker_profile == "aggressive":
                        interaction_probability = min(0.90, interaction_probability + 0.05)

                    if self.np_random.random() < interaction_probability:
                        self.decoy_interactions += 1
                        applied_attack_progress = baseline_delta * 0.30
                        reward += 5.0
                        reward_components["successful_fake_file_interaction"] = 5.0
                        delay_success = True
                        outcome = (
                            "SUCCESS: attacker opened the synthetic honeyfile; "
                            "decoy interaction logged and attacker diverted."
                        )
                    else:
                        applied_attack_progress = baseline_delta
                        reward -= 0.20
                        reward_components["ineffective_deception_cost"] = -0.20
                        outcome = "Decoy served but not engaged; attacker keeps progressing."
                else:
                    applied_attack_progress = baseline_delta
                    reward -= 0.20
                    reward_components["decoy_budget_exhausted_cost"] = -0.20
                    outcome = "Episode decoy budget exhausted; attacker continues."

            elif action == 2:
                # Throttling slows simulated campaign progress; this does not
                # change the actual Colab CPU or any host process.
                applied_attack_progress = baseline_delta * 0.30
                reward -= 0.10
                reward_components["throttling_resource_cost"] = -0.10
                delay_success = True
                outcome = "Tarpit applied in simulation; attacker progression reduced."

            elif action == 3:
                # In the simulator, terminating a malicious process contains it.
                # A real deployment would require additional safeguards.
                self.contained = True
                terminated = True
                reward += 3.0
                reward_components["successful_malicious_containment"] = 3.0
                outcome = "Malicious process contained by simulated termination."

            if not terminated:
                self.attack_progress = float(
                    min(100.0, self.attack_progress + applied_attack_progress)
                )
                if self.attack_progress >= 100.0:
                    self.compromised = True
                    terminated = True
                    reward -= 10.0
                    reward_components["attacker_goal_completed"] = -10.0
                    outcome = "RANSOMWARE DETONATION: attacker completed its simulated goal."

        if (not terminated) and self.episode_step >= self.max_episode_steps:
            truncated = True
            outcome += " Episode time limit reached."

        self._episode_finished = bool(terminated or truncated)
        observation = self._get_observation()

        info: Dict[str, Any] = {
            "episode_step": self.episode_step,
            "event_name": event_name,
            "event_code": self.last_event_code,
            "action_name": self.ACTION_NAMES[action],
            "outcome": outcome,
            "threat_score": self.threat_score,
            "attack_progress_pct": round(self.attack_progress, 2),
            "applied_attack_progress": round(applied_attack_progress, 3),
            "delay_success": delay_success,
            "decoy_interactions": self.decoy_interactions,
            "is_malicious": not self.is_benign,  # Evaluation-only ground truth.
            "attacker_profile": self.attacker_profile,
            "contained": self.contained,
            "compromised": self.compromised,
            "false_termination": self.false_termination,
            "reward_components": reward_components,
        }
        return observation, float(reward), terminated, truncated, info

    def close(self) -> None:
        """No external resources are opened by this in-memory environment."""
        return None


print("ProvenanceDeceptionEnv defined.")



# ===== Exported notebook code cell 8 =====
# Check that reset(), step(), action_space, and observation_space follow Gymnasium.
validation_env = ProvenanceDeceptionEnv(max_episode_steps=40, benign_probability=0.20)
check_env(validation_env, warn=True)
print("Environment validation passed.")

# Short deterministic smoke test: leave an aggressive attacker unopposed.
smoke_env = ProvenanceDeceptionEnv(max_episode_steps=12, benign_probability=0.0)
obs, reset_info = smoke_env.reset(
    seed=SEED,
    options={"force_benign": False, "attacker_profile": "aggressive"},
)
print("Initial observation:", obs)

for _ in range(5):
    obs, reward, terminated, truncated, info = smoke_env.step(0)
    print(
        f"step={info['episode_step']:02d} | event={info['event_name']} | "
        f"progress={info['attack_progress_pct']:5.1f}% | reward={reward:5.2f}"
    )
    if terminated or truncated:
        break
smoke_env.close()



# ===== Exported notebook code cell 10 =====
# Complete PPO training cell.
# This cell defines EpisodeRewardCallback BEFORE creating reward_callback.
# Run the full cell, not only selected lines from its middle or end.

from typing import List
from stable_baselines3 import PPO
from stable_baselines3.common.callbacks import BaseCallback
from stable_baselines3.common.monitor import Monitor
from stable_baselines3.common.vec_env import DummyVecEnv

# The custom environment is defined in Section 3. Fail with a useful message
# rather than an obscure NameError if the notebook was executed out of order.
if "ProvenanceDeceptionEnv" not in globals():
    raise RuntimeError(
        "ProvenanceDeceptionEnv is not defined. Run Sections 2–3 first "
        "(installation, imports, environment definition, and validation)."
    )

if "SEED" not in globals():
    SEED = 42


class EpisodeRewardCallback(BaseCallback):
    """Collect completed episode returns from the Monitor wrapper."""

    def __init__(self, verbose: int = 0) -> None:
        super().__init__(verbose=verbose)
        self.episode_rewards: List[float] = []
        self.episode_lengths: List[int] = []
        self.timesteps: List[int] = []

    def _on_step(self) -> bool:
        # DummyVecEnv provides one info dictionary per environment.
        infos = self.locals.get("infos", [])
        for info in infos:
            episode_info = info.get("episode")
            if episode_info is not None:
                self.episode_rewards.append(float(episode_info["r"]))
                self.episode_lengths.append(int(episode_info["l"]))
                self.timesteps.append(int(self.num_timesteps))
        return True


TRAIN_TIMESTEPS: int = 30_000
MODEL_PATH: str = "/content/mirage_ppo_policy"


def make_training_env() -> Monitor:
    """Create a fresh monitored simulator for PPO."""
    return Monitor(
        ProvenanceDeceptionEnv(
            max_episode_steps=40,
            benign_probability=0.20,
        )
    )


# Explicitly recreate all training objects when this cell is rerun.
vec_env = DummyVecEnv([make_training_env])
reward_callback = EpisodeRewardCallback()

try:
    model = PPO(
        policy="MlpPolicy",
        env=vec_env,
        learning_rate=3e-4,
        n_steps=512,
        batch_size=64,
        n_epochs=10,
        gamma=0.99,
        gae_lambda=0.95,
        clip_range=0.20,
        ent_coef=0.01,
        vf_coef=0.50,
        max_grad_norm=0.50,
        verbose=1,
        seed=SEED,
        device="auto",
    )

    model.learn(
        total_timesteps=TRAIN_TIMESTEPS,
        callback=reward_callback,
    )

    model.save(MODEL_PATH)
    print(f"\nPPO training complete. Model saved to: {MODEL_PATH}.zip")
    print(
        "Completed training episodes recorded: "
        f"{len(reward_callback.episode_rewards)}"
    )
    print(
        "Callback data are now available as `reward_callback.episode_rewards` "
        "and `reward_callback.timesteps`."
    )
finally:
    # Closing the vector environment does not delete the callback or trained model.
    vec_env.close()



# ===== Exported notebook code cell 12 =====
# Plot the episode returns collected during PPO training.
# This cell intentionally checks its prerequisite and explains how to fix it.

if "reward_callback" not in globals():
    raise RuntimeError(
        "No `reward_callback` exists in this runtime. Run the COMPLETE PPO "
        "training code cell in Section 4 first. That cell defines "
        "EpisodeRewardCallback, trains PPO, and records completed episodes."
    )

if not hasattr(reward_callback, "episode_rewards") or not hasattr(reward_callback, "timesteps"):
    raise RuntimeError(
        "The current reward_callback is not the MIRAGE EpisodeRewardCallback. "
        "Re-run the complete PPO training cell in Section 4."
    )

episode_returns = np.asarray(reward_callback.episode_rewards, dtype=np.float32)
episode_timesteps = np.asarray(reward_callback.timesteps, dtype=np.int64)

if episode_returns.size != episode_timesteps.size:
    raise RuntimeError(
        "Callback data are inconsistent: episode return and timestep arrays "
        "have different lengths. Re-run the complete PPO training cell."
    )

plt.figure(figsize=(11, 5))
if episode_returns.size > 0:
    plt.plot(
        episode_timesteps,
        episode_returns,
        alpha=0.30,
        linewidth=1.0,
        label="Episode return",
    )
    window = min(20, int(episode_returns.size))
    moving_average = np.convolve(
        episode_returns,
        np.ones(window, dtype=np.float32) / window,
        mode="valid",
    )
    moving_x = episode_timesteps[window - 1:]
    plt.plot(
        moving_x,
        moving_average,
        linewidth=2.0,
        label=f"Moving average ({window} episodes)",
    )
else:
    print(
        "PPO training completed, but no episode ended during the recorded "
        "training run, so there are no episode returns to plot."
    )

plt.title("MIRAGE PPO Training: Episode Return")
plt.xlabel("Training timesteps")
plt.ylabel("Episode return")
plt.grid(True, alpha=0.25)
if episode_returns.size > 0:
    plt.legend()
plt.tight_layout()
plt.savefig("/content/mirage_training_curve.png", dpi=160, bbox_inches="tight")
plt.show()

if episode_returns.size > 0:
    print(f"Mean episode return (all training episodes): {episode_returns.mean():.2f}")
    print(f"Mean return (last 20 episodes): {episode_returns[-20:].mean():.2f}")
else:
    print("No mean episode return is available yet.")



# ===== Exported notebook code cell 14 =====
evaluation_scenarios: List[Dict[str, Any]] = [
    {"name": "Aggressive attacker", "force_benign": False, "profile": "aggressive"},
    {"name": "Stealthy attacker", "force_benign": False, "profile": "stealthy"},
    {"name": "Opportunistic attacker", "force_benign": False, "profile": "opportunistic"},
    {"name": "Aggressive attacker (new seed)", "force_benign": False, "profile": "aggressive"},
    {"name": "Benign workload control", "force_benign": True, "profile": "opportunistic"},
]

eval_env = ProvenanceDeceptionEnv(max_episode_steps=40, benign_probability=0.0)
evaluation_results: List[Dict[str, Any]] = []

for episode_index, scenario in enumerate(evaluation_scenarios, start=1):
    print("\n" + "=" * 92)
    print(f"EVALUATION EPISODE {episode_index}/5 — {scenario['name']}")
    print("=" * 92)

    observation, reset_info = eval_env.reset(
        seed=SEED + 1000 + episode_index,
        options={
            "force_benign": scenario["force_benign"],
            "attacker_profile": scenario["profile"],
        },
    )

    total_reward: float = 0.0
    step_count: int = 0
    final_info: Dict[str, Any] = {}
    terminated = False
    truncated = False

    while not (terminated or truncated):
        action_array, _ = model.predict(observation, deterministic=True)
        action = int(np.asarray(action_array).item())

        observation, reward, terminated, truncated, info = eval_env.step(action)
        total_reward += float(reward)
        step_count += 1
        final_info = info

        # This internal progress value is printed for analysis only; it is not
        # part of the observation supplied to the learned policy.
        print(
            f"t={info['episode_step']:02d} | "
            f"event={info['event_name']:<39} | "
            f"risk={info['threat_score']:2d}/10 | "
            f"action={info['action_name']:<29} | "
            f"progress={info['attack_progress_pct']:6.1f}% | "
            f"reward={reward:6.2f}\n    -> {info['outcome']}"
        )

    if final_info.get("compromised", False):
        episode_status = "COMPROMISED — simulated attacker reached its goal"
    elif final_info.get("contained", False):
        episode_status = "CONTAINED — malicious process terminated in simulation"
    elif final_info.get("false_termination", False):
        episode_status = "FALSE TERMINATION — benign process was terminated"
    elif truncated:
        episode_status = "TIME LIMIT — no simulated detonation before episode ended"
    else:
        episode_status = "ENDED"

    result = {
        "episode": episode_index,
        "scenario": scenario["name"],
        "steps": step_count,
        "total_reward": round(total_reward, 2),
        "status": episode_status,
        "compromised": bool(final_info.get("compromised", False)),
        "contained": bool(final_info.get("contained", False)),
        "false_termination": bool(final_info.get("false_termination", False)),
        "decoy_interactions": int(final_info.get("decoy_interactions", 0)),
        "final_threat_score": int(final_info.get("threat_score", 0)),
    }
    evaluation_results.append(result)
    print("\nEPISODE SUMMARY:", result)

    if scenario["force_benign"]:
        assert not result["compromised"], "A benign workload cannot detonate in this simulator."

eval_env.close()

print("\n" + "=" * 92)
print("FIVE-EPISODE EVALUATION SUMMARY")
print("=" * 92)
for result in evaluation_results:
    print(
        f"Episode {result['episode']}: {result['scenario']:<34} | "
        f"return={result['total_reward']:>7.2f} | steps={result['steps']:>2} | "
        f"{result['status']}"
    )

mean_eval_return = float(np.mean([r["total_reward"] for r in evaluation_results]))
compromises = sum(int(r["compromised"]) for r in evaluation_results)
false_terminations = sum(int(r["false_termination"]) for r in evaluation_results)
print(f"\nMean evaluation return: {mean_eval_return:.2f}")
print(f"Simulated compromises: {compromises}/5")
print(f"False benign terminations: {false_terminations}/1 benign control episode")



# ===== Exported notebook code cell 16 =====
import csv

RESULTS_CSV: str = "/content/mirage_evaluation_results.csv"
with open(RESULTS_CSV, "w", newline="", encoding="utf-8") as csv_file:
    fieldnames = list(evaluation_results[0].keys())
    writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
    writer.writeheader()
    writer.writerows(evaluation_results)

print(f"Evaluation CSV saved to: {RESULTS_CSV}")
print(f"Policy archive saved to: {MODEL_PATH}.zip")
print("Training curve saved to: /content/mirage_training_curve.png")
