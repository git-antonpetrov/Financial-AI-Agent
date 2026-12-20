"""Определяет закреплённые версии автономных моделей коррекции."""

from hashlib import file_digest
from pathlib import Path

SAGE = "ai-forever/sage-fredt5-distilled-95m/resolve/ed51b4a46603931380951a3d8456685c9215864f"
QWEN = "unsloth/Qwen3-1.7B-GGUF/resolve/d7f544eead698dbd1f15126ef60b45a1e1933222/Qwen3-1.7B-Q4_K_M.gguf"
QWEN_HASH = "b139949c5bd74937ad8ed8c8cf3d9ffb1e99c866c823204dc42c0d91fa181897"
QWEN_MODELS = {
    "qwen3-1.7b": ("Qwen3 1.7B Q4_K_M", 1107409472, QWEN_HASH, QWEN),
    "qwen3-4b": (
        "Qwen3 4B Instruct 2507 Q4_K_M",
        2497281120,
        "3605803b982cb64aead44f6c1b2ae36e3acdb41d8e46c8a94c6533bc4c67e597",
        "unsloth/Qwen3-4B-Instruct-2507-GGUF/resolve/a06e946bb6b655725eafa393f4a9745d460374c9/Qwen3-4B-Instruct-2507-Q4_K_M.gguf",
    ),
    "qwen2.5-7b": (
        "Qwen2.5 7B Instruct Q4_K_M",
        4683074240,
        "65b8fcd92af6b4fefa935c625d1ac27ea29dcb6ee14589c55a8f115ceaaa1423",
        "bartowski/Qwen2.5-7B-Instruct-GGUF/resolve/8911e8a47f92bac19d6f5c64a2e2095bd2f7d031/Qwen2.5-7B-Instruct-Q4_K_M.gguf",
    ),
    "qwen3-8b": (
        "Qwen3 8B Q4_K_M",
        5027784512,
        "120307ba529eb2439d6c430d94104dabd578497bc7bfe7e322b5d9933b449bd4",
        "unsloth/Qwen3-8B-GGUF/resolve/a6adef130ffb23ddaf1a62fec9dced968c9bc482/Qwen3-8B-Q4_K_M.gguf",
    ),
}
SAGE_FILES = {
    "added_tokens.json": "72eb0881ed66d14bf9bdef9a7d2e349feac12192b637cea434eb8d613363d096",
    "config.json": "72b90b12d36ff093addc0a9ebb5a787d66f9d63179c26eaba0403e18af04495d",
    "generation_config.json": "5acde765853e2cb8bcbd8cb58b2ee4576a68169db358ec3ece84034d13f753cb",
    "special_tokens_map.json": "b0f214e9f7abc4670a0a45ebd82a0695eb9555848fe719dc52dc66b83604d827",
    "tokenizer_config.json": "f3cdf7bc5498f4698b6822de7c9c5bef60e76cd9aec7db8d0d3f26c09945d713",
    "vocab.json": "a1bbb734326805d8ef4c6ff183cc6b7bbaa382e666f5eaa2c9b2381c4ea89378",
    "merges.txt": "bd05ba8658a199897510cd84cd98ec1424c812259db6e03319c33a5bfcac2b90",
    "model.safetensors": "e005b48ae460cbf5f82f0f3da8b13d5df7c2c98eb1e02ed8a7d525d3de7a9bfe",
}


def verify(path: Path, expected: str) -> None:
    """Сверяет локальные веса до инициализации нативного движка."""
    with path.open("rb") as stream:
        if file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError(f"Неверная контрольная сумма {path.name}")
