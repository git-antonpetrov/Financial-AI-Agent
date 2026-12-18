"""Выполняет детекцию, CTC-распознавание и разметку через локальный Paddle Inference."""

from pathlib import Path

import cv2
import numpy as np
import yaml

from .ocr_models import verify_models

Box = tuple[int, int, int, int]
Detection = tuple[Box, str, float]
_DET = "PP-OCRv5_mobile_det"
_REC = "eslav_PP-OCRv5_mobile_rec"
_LAYOUT = "PP-DocLayout-S"
_CELLS = "RT-DETR-L_wired_table_cell_det"


def _normalize(image: np.ndarray) -> np.ndarray:
    pixels = image.astype(np.float32) / 255
    pixels -= (0.485, 0.456, 0.406)
    pixels /= (0.229, 0.224, 0.225)
    return pixels


def _ctc(scores: np.ndarray, alphabet: list[str]) -> tuple[str, float]:
    """Сворачивает повторы меток, сохраняя разделённые пустой меткой символы."""
    if scores.shape[1] != len(alphabet):
        raise ValueError("Словарь и выход распознавателя не совпадают.")
    ids = scores.argmax(axis=1)
    mask = (ids != 0) & np.r_[True, ids[1:] != ids[:-1]]
    if not mask.any():
        return "", 0.0
    text = "".join(alphabet[i] for i in ids[mask])
    return text.strip(), float(np.clip(scores[mask, ids[mask]].mean(), 0, 1))


def _regions(prob: np.ndarray, width: int, height: int) -> list[Box]:
    """Выделяет строки по карте DB, расширяет рамки и возвращает пиксели исходника."""
    sy, sx = height / prob.shape[0], width / prob.shape[1]
    contours, _ = cv2.findContours((prob > 0.3).astype(np.uint8), cv2.RETR_LIST, cv2.CHAIN_APPROX_SIMPLE)
    if len(contours) > 1000:
        raise ValueError("Слишком много контуров в области OCR.")
    boxes = []
    for contour in contours:
        x, y, w, h = cv2.boundingRect(contour)
        if min(w, h) < 3:
            continue
        mask = np.zeros((h, w), dtype=np.uint8)
        cv2.drawContours(mask, [contour], -1, 1, cv2.FILLED, offset=(-x, -y))
        if cv2.mean(prob[y : y + h, x : x + w], mask)[0] < 0.6:
            continue
        pad = 1.5 * w * h / (2 * (w + h))
        left = max(0, int((x - pad) * sx))
        top = max(0, int((y - pad) * sy))
        right = min(width, int(np.ceil((x + w + pad) * sx)))
        bottom = min(height, int(np.ceil((y + h + pad) * sy)))
        boxes.append((left, top, right, bottom))
    return sorted(boxes, key=lambda b: (b[1], b[0]))


class PaddleCPU:
    """Загружает проверенные предикторы по требованию в процессе одного документа."""

    version = "paddle-3.3.1-ppocrv5-eslav-1"

    def __init__(self, directory: Path):
        verify_models(directory)
        self.directory = directory
        self._models = {}
        self._alphabet = ["", *self._config(_REC)["PostProcess"]["character_dict"], " "]
        self._labels = self._config(_LAYOUT)["label_list"]

    def _config(self, name: str) -> dict:
        return yaml.safe_load((self.directory / name / "inference.yml").read_text(encoding="utf-8"))

    def _predict(self, name: str, image: np.ndarray, **inputs: np.ndarray) -> np.ndarray:
        if name not in self._models:
            from paddle import inference

            folder = self.directory / name
            config = inference.Config(str(folder / "inference.json"), str(folder / "inference.pdiparams"))
            config.disable_gpu()
            config.disable_glog_info()
            config.set_cpu_math_library_num_threads(1)
            config.disable_mkldnn()
            self._models[name] = inference.create_predictor(config)
        model = self._models[name]
        inputs["image" if inputs else "x"] = image.transpose(2, 0, 1)[None]
        for key in model.get_input_names():
            model.get_input_handle(key).copy_from_cpu(np.ascontiguousarray(inputs[key], dtype=np.float32))
        model.run()
        return model.get_output_handle(model.get_output_names()[0]).copy_to_cpu()

    def recognize_line(self, crop: np.ndarray) -> tuple[str, float]:
        """Читает уже локализованную строку без повторной детекции."""
        h, w = crop.shape[:2]
        width = min(3200, max(1, round(48 * w / h)))
        data = np.zeros((48, max(320, width), 3), np.float32)
        data[:, :width] = cv2.resize(crop, (width, 48)).astype(np.float32) / 127.5 - 1
        return _ctc(self._predict(_REC, data)[0], self._alphabet)

    def lines(self, image: np.ndarray) -> list[Detection]:
        """Возвращает строки с оценкой CTC и координатами на переданном растре BGR."""
        h, w = image.shape[:2]
        scale = min(1.0, 1600 / max(h, w))
        size = tuple(max(32, round(n * scale / 32) * 32) for n in (w, h))
        prob = self._predict(_DET, _normalize(cv2.resize(image, size)))[0, 0]
        result = []
        for box in _regions(prob, w, h):
            left, top, right, bottom = box
            text, confidence = self.recognize_line(image[top:bottom, left:right])
            if text:
                result.append((box, text, confidence))
        return result

    def _objects(self, name: str, image: np.ndarray, side: int, labels: list[str]) -> list[Detection]:
        h, w = image.shape[:2]
        resized = cv2.resize(image[:, :, ::-1], (side, side), interpolation=cv2.INTER_CUBIC)
        normalized = _normalize(resized) if name == _LAYOUT else resized.astype(np.float32) / 255
        rows = self._predict(
            name, normalized, im_shape=np.array([[side, side]]), scale_factor=np.array([[side / h, side / w]])
        )
        result = []
        for category, score, x1, y1, x2, y2 in rows.reshape(-1, 6):
            if score < 0.5 or category < 0:
                continue
            box = (max(0, round(x1)), max(0, round(y1)), min(w, round(x2)), min(h, round(y2)))
            if box[0] < box[2] and box[1] < box[3]:
                result.append((box, labels[int(category)], float(score)))
        return result

    def layout(self, image: np.ndarray) -> list[Detection]:
        """Определяет типы областей страницы с помощью PP-DocLayout-S."""
        return self._objects(_LAYOUT, image, 480, self._labels)

    def table(self, image: np.ndarray) -> list[Box]:
        """Возвращает прямоугольники ячеек сетки по RT-DETR-L."""
        return [box for box, _, _ in self._objects(_CELLS, image, 640, ["cell"])]
