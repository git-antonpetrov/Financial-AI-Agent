"""Определяет закреплённые версии моделей постраничного каскада."""

from dataclasses import dataclass
from hashlib import file_digest
from pathlib import Path

_HUB = "https://huggingface.co/"
_VL2 = "52d6c8ffea26cc873ac5ad116f8631268d7eb503"
_VL4 = "1cd86afb9a95c410a6038ab3b40d8b578c892266"
_VL8I = "f982a07559d4a2f6c8744d840bf6fccab30eea96"
_VL8T = "bca5838231f8cc1303cf8810afffcfbdc41bc75a"
_DEEPSEEK = "cd260e6152ba062ca518adff60438f529c92ef69"


@dataclass(frozen=True)
class ModelSpec:
    """Описывает выбранную модель, её проектор и режим рассуждения."""

    title: str
    size: int
    sha256: str
    url: str
    vision: bool
    thinking: bool
    mmproj_size: int = 0
    mmproj_sha256: str = ""
    mmproj_url: str = ""

    @property
    def package_size(self) -> int:
        """Возвращает суммарный размер весов модели и проектора."""
        return self.size + self.mmproj_size


QWEN_MODELS = {
    "qwen3-vl-2b": ModelSpec(
        title="Qwen3 VL 2B Instruct Q4_K_M",
        size=1107409952,
        sha256="089d75c52f4b7ffc56ba998ffc50aae89fcafc755f9e7208aacca281dca6c2ae",
        url=_HUB + f"Qwen/Qwen3-VL-2B-Instruct-GGUF/resolve/{_VL2}/Qwen3VL-2B-Instruct-Q4_K_M.gguf",
        vision=True,
        thinking=False,
        mmproj_size=445053216,
        mmproj_sha256="f9a68fabba69c3b81e153367b2c7521030b0fa8bb0de400c9599c8e6725f9c82",
        mmproj_url=_HUB + f"Qwen/Qwen3-VL-2B-Instruct-GGUF/resolve/{_VL2}/mmproj-Qwen3VL-2B-Instruct-Q8_0.gguf",
    ),
    "qwen3-vl-4b": ModelSpec(
        title="Qwen3 VL 4B Instruct Q4_K_M",
        size=2497281664,
        sha256="66358cb18bb6b3b1b6675aa412c7a88ef01d228f481184d13668e5201c730a0a",
        url=_HUB + f"Qwen/Qwen3-VL-4B-Instruct-GGUF/resolve/{_VL4}/Qwen3VL-4B-Instruct-Q4_K_M.gguf",
        vision=True,
        thinking=False,
        mmproj_size=453974304,
        mmproj_sha256="30ba2c7dd3127a4561b6cba9d13d0f711c91bdb38742e2f56d73c8cb596bd06d",
        mmproj_url=_HUB + f"Qwen/Qwen3-VL-4B-Instruct-GGUF/resolve/{_VL4}/mmproj-Qwen3VL-4B-Instruct-Q8_0.gguf",
    ),
    "qwen3-vl-8b-instruct": ModelSpec(
        title="Qwen3 VL 8B Instruct Q4_K_M",
        size=5027784800,
        sha256="67d1659bfe71b89d50b45a4ad1a9e5b997e5bb16ce5da66a6a6167abd569e9e2",
        url=_HUB + f"Qwen/Qwen3-VL-8B-Instruct-GGUF/resolve/{_VL8I}/Qwen3VL-8B-Instruct-Q4_K_M.gguf",
        vision=True,
        thinking=False,
        mmproj_size=752289728,
        mmproj_sha256="c6ba85508d82f42590e6eb77d5340369ab6fecf107a7561d809523d8aa5f3bfd",
        mmproj_url=_HUB + f"Qwen/Qwen3-VL-8B-Instruct-GGUF/resolve/{_VL8I}/mmproj-Qwen3VL-8B-Instruct-Q8_0.gguf",
    ),
    "qwen3-vl-8b-thinking": ModelSpec(
        title="Qwen3 VL 8B Thinking Q4_K_M",
        size=5027784704,
        sha256="9e54ca761ab1eb0e8bf9eddae356fd3535b910b3bf3e38e10c914f42cf8751cb",
        url=_HUB + f"Qwen/Qwen3-VL-8B-Thinking-GGUF/resolve/{_VL8T}/Qwen3VL-8B-Thinking-Q4_K_M.gguf",
        vision=True,
        thinking=True,
        mmproj_size=752289728,
        mmproj_sha256="c6aebeb17ab596dda1976629ea4ed1bdb94d506fd198630eb8567ae11cfb4684",
        mmproj_url=_HUB + f"Qwen/Qwen3-VL-8B-Thinking-GGUF/resolve/{_VL8T}/mmproj-Qwen3VL-8B-Thinking-Q8_0.gguf",
    ),
}

DEEPSEEK = ModelSpec(
    title="DeepSeek-OCR-2 Q4_K_M",
    size=1950326752,
    sha256="f0a77235460737186df1002e3b37dcd637a239f56d76980853cbd6fc397ce375",
    url=_HUB + f"moonbox-dev/DeepSeek-OCR-2-GGUF/resolve/{_DEEPSEEK}/deepseek-ocr-2-Q4_K_M.gguf",
    vision=True,
    thinking=False,
    mmproj_size=927858048,
    mmproj_sha256="9083825ad7ce17799b7160ae956e7962a069362b8869b5b16a190a20a91afa58",
    mmproj_url=_HUB + f"moonbox-dev/DeepSeek-OCR-2-GGUF/resolve/{_DEEPSEEK}/mmproj-deepseek-ocr-2-F16.gguf",
)

CASCADE_STAGES = ("paddle", "deepseek", "qwen")
VISUAL_FORMATS = frozenset({"pdf", "png", "jpeg", "tiff", "bmp", "webp"})


def model_spec(model: str) -> ModelSpec:
    """Возвращает описание известной модели."""
    if model not in QWEN_MODELS:
        raise ValueError("Неизвестная модель")
    return QWEN_MODELS[model]


def write_identity(directory: Path, model: str) -> None:
    """Сохраняет идентификатор выбранной модели рядом с весами Qwen."""
    model_spec(model)
    (directory / "qwen.id").write_text(model + "\n", encoding="ascii")


def identify(directory: Path) -> ModelSpec:
    """Определяет установленную модель по маркеру, размеру и контрольной сумме."""
    path = directory / "qwen.gguf"
    marker = directory / "qwen.id"
    if marker.is_file():
        spec = model_spec(marker.read_text(encoding="ascii").strip())
        if path.stat().st_size != spec.size:
            raise ValueError("Неизвестная сборка Qwen")
        verify(path, spec.sha256)
        if spec.vision:
            verify(directory / "qwen.mmproj.gguf", spec.mmproj_sha256)
        return spec
    size = path.stat().st_size
    matches = [spec for spec in QWEN_MODELS.values() if spec.size == size]
    if len(matches) != 1:
        raise ValueError("Неизвестная сборка Qwen")
    spec = matches[0]
    verify(path, spec.sha256)
    if spec.vision:
        verify(directory / "qwen.mmproj.gguf", spec.mmproj_sha256)
    return spec


def verify(path: Path, expected: str) -> None:
    """Сверяет локальные веса до инициализации нативного движка."""
    with path.open("rb") as stream:
        if file_digest(stream, "sha256").hexdigest() != expected:
            raise ValueError(f"Неверная контрольная сумма {path.name}")
