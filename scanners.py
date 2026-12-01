from __future__ import annotations

import cv2
import numpy as np


def _build_module_map(bgr: np.ndarray) -> np.ndarray:
    """Build a normalized module-strength map from darkness, LAB L-channel, and saturation."""
    b, g, r = cv2.split(bgr)
    min_rgb = np.minimum(np.minimum(r, g), b).astype(np.float32)
    darkness = np.clip(255.0 - min_rgb, 0.0, 255.0)

    hsv = cv2.cvtColor(bgr, cv2.COLOR_BGR2HSV).astype(np.float32)
    sat = hsv[:, :, 1]

    lab = cv2.cvtColor(bgr, cv2.COLOR_BGR2LAB).astype(np.float32)
    l_dark = np.clip(255.0 - lab[:, :, 0], 0.0, 255.0)

    combined = np.maximum(darkness, np.maximum(sat * 0.9, l_dark * 0.8))
    max_val = float(combined.max())
    if max_val > 0.0:
        combined = (combined / max_val) * 255.0
    return combined.astype(np.uint8)


def _detect_finder_centers(strength: np.ndarray) -> list[tuple[float, float]]:
    """Detect candidate finder pattern centers via 1:1:3:1:1 run-length scan (horizontal + vertical)."""
    h, w = strength.shape[:2]
    if h < 40 or w < 40:
        return []

    _, binary = cv2.threshold(strength, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
    kernel = cv2.getStructuringElement(cv2.MORPH_ELLIPSE, (3, 3))
    binary = cv2.morphologyEx(binary, cv2.MORPH_CLOSE, kernel, iterations=1)

    raw_points: list[tuple[float, float]] = []

    def _scan_line(line: np.ndarray, fixed_coord: float, horizontal: bool) -> None:
        runs: list[tuple[int, int]] = []
        start = None
        for idx, val in enumerate(line):
            if val > 0 and start is None:
                start = idx
            elif val == 0 and start is not None:
                runs.append((start, idx - start))
                start = None
        if start is not None:
            runs.append((start, len(line) - start))

        for i in range(len(runs) - 4):
            lengths = [runs[j][1] for j in range(i, i + 5)]
            total = sum(lengths)
            if total < 12:
                continue
            unit = total / 7.0
            if unit <= 0:
                continue
            ratios = [l / unit for l in lengths]
            expected = [1.0, 1.0, 3.0, 1.0, 1.0]
            if all(abs(a - b) <= 0.6 for a, b in zip(ratios, expected)):
                mid = runs[i][0] + total / 2.0
                if horizontal:
                    raw_points.append((mid, fixed_coord))
                else:
                    raw_points.append((fixed_coord, mid))

    step_y = max(1, h // 220)
    for y in range(0, h, step_y):
        _scan_line(binary[y], float(y), horizontal=True)

    step_x = max(1, w // 220)
    for x in range(0, w, step_x):
        _scan_line(binary[:, x], float(x), horizontal=False)

    clustered: list[tuple[float, float]] = []
    for px, py in raw_points:
        placed = False
        for idx, (mx, my) in enumerate(clustered):
            if ((px - mx) ** 2 + (py - my) ** 2) ** 0.5 < 22.0:
                clustered[idx] = ((mx + px) / 2.0, (my + py) / 2.0)
                placed = True
                break
        if not placed:
            clustered.append((px, py))

    return clustered


def _order_quad_from_finders(points: list[tuple[float, float]]) -> np.ndarray | None:
    """Order 3 finder centers into [top_left, top_right, bottom_right, bottom_left]."""
    if len(points) < 3:
        return None

    pts = np.array(points, dtype=np.float32)
    tl_idx = int(np.argmin(pts[:, 0] + pts[:, 1]))
    tl = pts[tl_idx]

    others = np.delete(pts, tl_idx, axis=0)
    if len(others) < 2:
        return None

    tr_idx = int(np.argmax(others[:, 0]))
    tr = others[tr_idx]

    bl_candidates = np.delete(others, tr_idx, axis=0)
    if len(bl_candidates) == 0:
        return None
    bl = bl_candidates[int(np.argmax(bl_candidates[:, 1]))]

    if np.allclose(tr, bl, atol=3.0):
        return None

    br = tr + bl - tl
    return np.array([tl, tr, br, bl], dtype=np.float32)


def _sample_grid(warped: np.ndarray, grid_size: int, center_ratio: float = 0.28) -> np.ndarray:
    """Sample a grid_size x grid_size binary matrix while excluding center logo from threshold."""
    side = warped.shape[0]
    cell = side / float(grid_size)
    vals = np.zeros((grid_size, grid_size), dtype=np.float32)

    for r in range(grid_size):
        for c in range(grid_size):
            y0 = max(0, int((r + 0.25) * cell))
            y1 = min(side, max(y0 + 1, int((r + 0.75) * cell)))
            x0 = max(0, int((c + 0.25) * cell))
            x1 = min(side, max(x0 + 1, int((c + 0.75) * cell)))
            patch = warped[y0:y1, x0:x1]
            vals[r, c] = float(np.mean(patch)) if patch.size else 0.0

    half = center_ratio / 2.0
    c0 = int(grid_size * (0.5 - half))
    c1 = int(grid_size * (0.5 + half))
    mask = np.ones_like(vals, dtype=bool)
    mask[c0:c1, c0:c1] = False

    non_center = vals[mask]
    threshold = float(np.median(non_center)) if non_center.size else float(np.median(vals))
    return (vals >= threshold).astype(np.uint8)


def _render_matrix_image(matrix: np.ndarray, cell_px: int = 14, pad_cells: int = 4) -> np.ndarray:
    """Render a binary QR grid matrix into a clean BGR image for decoding."""
    n = matrix.shape[0]
    total = n + pad_cells * 2
    canvas = np.full((total * cell_px, total * cell_px), 255, dtype=np.uint8)

    for r in range(n):
        for c in range(n):
            if matrix[r, c] == 1:
                y1 = (r + pad_cells) * cell_px
                x1 = (c + pad_cells) * cell_px
                canvas[y1 : y1 + cell_px, x1 : x1 + cell_px] = 0

    return cv2.cvtColor(canvas, cv2.COLOR_GRAY2BGR)


def decode_qr_custom_grid(bgr: np.ndarray, detector: cv2.QRCodeDetector | None = None) -> str | None:
    """
    Attempt structural decoding via 2D finder detection, perspective warp,
    multi-version grid sampling, and clean matrix reconstruction.
    """
    if bgr is None or bgr.size == 0:
        return None

    qr_detector = detector or cv2.QRCodeDetector()
    strength = _build_module_map(bgr)
    centers = _detect_finder_centers(strength)
    quad = _order_quad_from_finders(centers)
    if quad is None:
        return None

    warp_dim = 460
    dst = np.array(
        [
            [40.0, 40.0],
            [warp_dim - 40.0, 40.0],
            [warp_dim - 40.0, warp_dim - 40.0],
            [40.0, warp_dim - 40.0],
        ],
        dtype=np.float32,
    )
    transform = cv2.getPerspectiveTransform(quad, dst)
    warped = cv2.warpPerspective(strength, transform, (warp_dim, warp_dim))

    for grid_n in (21, 25, 29, 33, 37, 41, 45):
        for c_ratio in (0.22, 0.30):
            matrix = _sample_grid(warped, grid_n, center_ratio=c_ratio)
            rebuilt = _render_matrix_image(matrix, cell_px=14, pad_cells=4)
            try:
                data, _, _ = qr_detector.detectAndDecode(rebuilt)
                if data and data.strip():
                    return data.strip()
            except Exception:
                continue

    return None
