import * as THREE from 'three';
import { OrbitControls } from 'three/addons/controls/OrbitControls.js';
import { CSS2DRenderer, CSS2DObject } from 'three/addons/renderers/CSS2DRenderer.js';

const container = document.getElementById('scene-container');
const dropOverlay = document.getElementById('drop-overlay');
const emptyOverlay = document.getElementById('empty-overlay');
const errorNotice = document.getElementById('error-notice');
const errorMessage = document.getElementById('error-message');
const closeErrorBtn = document.getElementById('close-error-btn');

const loadSampleBtn = document.getElementById('load-sample-btn');
const fileTreeInput = document.getElementById('file-tree-input');
const fileVerifyInput = document.getElementById('file-verify-input');
const fileProofInput = document.getElementById('file-proof-input');
const resetCamBtn = document.getElementById('reset-cam-btn');
const clearBtn = document.getElementById('clear-btn');
const reduceMotionBtn = document.getElementById('reduce-motion-btn');
const themeToggleBtn = document.getElementById('theme-toggle-btn');
const statusText = document.getElementById('status-text');
const rootHashBar = document.getElementById('root-hash-bar');
const rootHashValue = document.getElementById('root-hash-value');
const copyRootHashBtn = document.getElementById('copy-root-hash-btn');

const a11yToggleBtn = document.getElementById('a11y-toggle-btn');
const a11yChevron = document.getElementById('a11y-chevron');
const a11yContent = document.getElementById('a11y-content');
const legendToggleBtn = document.getElementById('legend-toggle-btn');
const legendChevron = document.getElementById('legend-chevron');
const legendContent = document.getElementById('legend-content');

const verifyBanner = document.getElementById('verify-banner');
const verifyBadge = document.getElementById('verify-badge');
const verifyRootExpected = document.getElementById('verify-root-expected');
const verifyRootActual = document.getElementById('verify-root-actual');
const closeVerifyBannerBtn = document.getElementById('close-verify-banner-btn');

const verifyPanel = document.getElementById('verify-panel');
const verifyLists = document.getElementById('verify-lists');
const closeVerifyPanelBtn = document.getElementById('close-verify-panel-btn');

const proofPanel = document.getElementById('proof-panel');
const proofBadge = document.getElementById('proof-badge');
const proofTargetMeta = document.getElementById('proof-target-meta');
const proofStepsList = document.getElementById('proof-steps-list');
const closeProofPanelBtn = document.getElementById('close-proof-panel-btn');

const inspectorPanel = document.getElementById('inspector-panel');
const closeInspectorBtn = document.getElementById('close-inspector-btn');
const inspectorKind = document.getElementById('inspector-kind');
const inspectorLevel = document.getElementById('inspector-level');
const inspectorIndex = document.getElementById('inspector-index');
const inspectorLabelKey = document.getElementById('inspector-label-key');
const inspectorLabel = document.getElementById('inspector-label');
const inspectorPromoted = document.getElementById('inspector-promoted');
const inspectorHash = document.getElementById('inspector-hash');
const copyHashBtn = document.getElementById('copy-hash-btn');

// Scene, camera, renderers
const scene = new THREE.Scene();
scene.background = new THREE.Color(0x0e0f11);

const camera = new THREE.PerspectiveCamera(50, window.innerWidth / window.innerHeight, 0.1, 1000);
camera.position.set(0, 14, 26);

const renderer = new THREE.WebGLRenderer({ antialias: true, powerPreference: 'high-performance' });
renderer.setSize(window.innerWidth, window.innerHeight);
renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
renderer.toneMapping = THREE.NoToneMapping;
container.appendChild(renderer.domElement);

const labelRenderer = new CSS2DRenderer();
labelRenderer.setSize(window.innerWidth, window.innerHeight);
labelRenderer.domElement.style.position = 'fixed';
labelRenderer.domElement.style.top = '0';
labelRenderer.domElement.style.left = '0';
labelRenderer.domElement.style.pointerEvents = 'none';
labelRenderer.domElement.style.zIndex = '5';
container.appendChild(labelRenderer.domElement);

const controls = new OrbitControls(camera, renderer.domElement);
controls.enableDamping = true;
controls.dampingFactor = 0.06;
controls.enablePan = true;
controls.screenSpacePanning = false;
controls.maxPolarAngle = Math.PI * 0.49;
controls.minDistance = 2.5;
controls.maxDistance = 320;
controls.listenToKeyEvents(window);

// Slow ambient particle field
const PARTICLE_COUNT = 420;
const particlePositions = new Float32Array(PARTICLE_COUNT * 3);
for (let i = 0; i < PARTICLE_COUNT; i++) {
  particlePositions[i * 3] = (Math.random() - 0.5) * 140;
  particlePositions[i * 3 + 1] = Math.random() * 55 + 1;
  particlePositions[i * 3 + 2] = (Math.random() - 0.5) * 140;
}
const particleGeo = new THREE.BufferGeometry();
particleGeo.setAttribute('position', new THREE.BufferAttribute(particlePositions, 3));
const particleCanvas = document.createElement('canvas');
particleCanvas.width = 64;
particleCanvas.height = 64;
const particleContext = particleCanvas.getContext('2d');
particleContext.beginPath();
particleContext.arc(32, 32, 31, 0, Math.PI * 2);
particleContext.clip();
const particleGradient = particleContext.createRadialGradient(32, 32, 0, 32, 32, 32);
particleGradient.addColorStop(0, 'rgba(255, 255, 255, 1)');
particleGradient.addColorStop(0.55, 'rgba(255, 255, 255, 0.8)');
particleGradient.addColorStop(1, 'rgba(255, 255, 255, 0)');
particleContext.fillStyle = particleGradient;
particleContext.fillRect(0, 0, 64, 64);
const particleTexture = new THREE.CanvasTexture(particleCanvas);
const particles = new THREE.Points(
  particleGeo,
  new THREE.PointsMaterial({
    color: 0x5b6068,
    map: particleTexture,
    size: 0.1,
    transparent: true,
    alphaTest: 0.04,
    opacity: 0.16,
    depthWrite: false
  })
);
scene.add(particles);

// Empty-state floating 3D tree outline
const emptyGroup = new THREE.Group();
scene.add(emptyGroup);

function buildEmptyOutline() {
  const ghostLevels = [
    [new THREE.Vector3(-6, 3, 0), new THREE.Vector3(-2, 3, 0), new THREE.Vector3(2, 3, 0), new THREE.Vector3(6, 3, 0)],
    [new THREE.Vector3(-4, 6.8, 0), new THREE.Vector3(4, 6.8, 0)],
    [new THREE.Vector3(0, 10.6, 0)]
  ];
  const lineVerts = [];
  for (let l = 0; l < ghostLevels.length; l++) {
    for (let i = 0; i < ghostLevels[l].length; i++) {
      const p = ghostLevels[l][i];
      const isLeaf = l === 0;
      const isRoot = l === ghostLevels.length - 1;
      const geometry = isLeaf
        ? new THREE.PlaneGeometry(0.48, 0.48)
        : new THREE.TorusGeometry(isRoot ? 0.68 : 0.48, 0.045, 6, 32);
      const material = new THREE.MeshBasicMaterial({
        color: isRoot ? 0xe0a030 : 0x858a92,
        transparent: true,
        opacity: 0.72,
        side: THREE.DoubleSide
      });
      const mesh = new THREE.Mesh(geometry, material);
      mesh.position.copy(p);
      emptyGroup.add(mesh);
      if (l > 0) {
        const c0 = ghostLevels[l - 1][i * 2];
        const c1 = ghostLevels[l - 1][i * 2 + 1];
        if (c0) lineVerts.push(p.x, p.y, p.z, c0.x, c0.y, c0.z);
        if (c1) lineVerts.push(p.x, p.y, p.z, c1.x, c1.y, c1.z);
      }
    }
  }
  const edgeGeo = new THREE.BufferGeometry();
  edgeGeo.setAttribute('position', new THREE.Float32BufferAttribute(lineVerts, 3));
  const edgeMat = new THREE.LineBasicMaterial({ color: 0x3a3d42 });
  emptyGroup.add(new THREE.LineSegments(edgeGeo, edgeMat));
}
buildEmptyOutline();

// Loaded data & tree state
const treeGroup = new THREE.Group();
const pulseGroup = new THREE.Group();
scene.add(treeGroup);
scene.add(pulseGroup);

let loadedTree = null;
let loadedVerify = null;
let loadedProof = null;
let currentPositions = [];
let nodeMeshes = [];
let activePulses = [];
let hoveredMesh = null;
let selectedMesh = null;
let cameraAnim = null;

// Flat node geometry and unlit selection/pulse accents
const leafGeo = new THREE.PlaneGeometry(1, 1);
const ringGeo = new THREE.TorusGeometry(0.72, 0.055, 6, 36);
const selectionRingGeo = new THREE.TorusGeometry(0.92, 0.035, 6, 48);
const pulseGeo = new THREE.SphereGeometry(0.12, 12, 8);

const raycaster = new THREE.Raycaster();
const pointer = new THREE.Vector2();
let pointerDownPos = { x: 0, y: 0 };
const pressedKeys = new Set();
let errorTimer = null;

// Reduce motion (respects prefers-reduced-motion) & overlay theme
const motionQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
let reduceMotion = motionQuery.matches;
let userOverrodeMotion = false;

function syncReduceMotionUI() {
  reduceMotionBtn.setAttribute('aria-pressed', String(reduceMotion));
  reduceMotionBtn.textContent = reduceMotion ? 'Motion reduced' : 'Reduce motion';
}
syncReduceMotionUI();

motionQuery.addEventListener('change', (e) => {
  if (!userOverrodeMotion) {
    reduceMotion = e.matches;
    if (reduceMotion) {
      clearPulses();
      cameraAnim = null;
    }
    syncReduceMotionUI();
  }
});

reduceMotionBtn.addEventListener('click', () => {
  userOverrodeMotion = true;
  reduceMotion = !reduceMotion;
  if (reduceMotion) {
    clearPulses();
    cameraAnim = null;
  }
  syncReduceMotionUI();
});

let lightOverlays = false;
themeToggleBtn.addEventListener('click', () => {
  lightOverlays = !lightOverlays;
  document.body.classList.toggle('light-overlays', lightOverlays);
  themeToggleBtn.setAttribute('aria-pressed', String(lightOverlays));
  themeToggleBtn.textContent = lightOverlays ? 'Dark UI' : 'Light UI';
});

a11yToggleBtn.addEventListener('click', () => {
  const expanded = a11yToggleBtn.getAttribute('aria-expanded') === 'true';
  const next = !expanded;
  a11yToggleBtn.setAttribute('aria-expanded', String(next));
  a11yContent.classList.toggle('hidden', !next);
  a11yChevron.textContent = next ? '−' : '+';
});

legendToggleBtn.addEventListener('click', () => {
  const expanded = legendToggleBtn.getAttribute('aria-expanded') === 'true';
  const next = !expanded;
  legendToggleBtn.setAttribute('aria-expanded', String(next));
  legendContent.classList.toggle('hidden', !next);
  legendChevron.textContent = next ? '−' : '+';
});

function showError(msg) {
  errorMessage.textContent = msg;
  errorNotice.classList.remove('hidden');
  if (errorTimer) clearTimeout(errorTimer);
  errorTimer = setTimeout(() => {
    errorNotice.classList.add('hidden');
  }, 6000);
}

function hideError() {
  if (errorTimer) clearTimeout(errorTimer);
  errorNotice.classList.add('hidden');
}

closeErrorBtn.addEventListener('click', hideError);

function setStatus(msg) {
  statusText.textContent = msg;
}

function updateRootHashBar(hash) {
  if (!hash) {
    rootHashValue.textContent = '';
    rootHashBar.classList.add('hidden');
    return;
  }
  rootHashValue.textContent = hash;
  rootHashBar.classList.remove('hidden');
}

function shortenHash(hash) {
  if (typeof hash !== 'string' || hash.length <= 16) return String(hash || '');
  return `${hash.slice(0, 8)}\u2026${hash.slice(-8)}`;
}

// CONTRACT.md schema validators
function isPlainObject(v) {
  return v !== null && typeof v === 'object' && !Array.isArray(v);
}

function isHex64(v) {
  return typeof v === 'string' && /^[0-9a-f]{64}$/.test(v);
}

function validateTreeJson(data) {
  if (!isPlainObject(data)) return 'tree.json must be a JSON object.';
  if (data.algorithm !== 'sha256') return 'tree.json: "algorithm" must be "sha256".';
  if (!Number.isInteger(data.leaf_count) || data.leaf_count < 0) {
    return 'tree.json: "leaf_count" must be a non-negative integer.';
  }
  if (!isHex64(data.root)) return 'tree.json: "root" must be a 64-char lowercase hex SHA-256 hash.';
  if (!Array.isArray(data.levels) || data.levels.length === 0) {
    return 'tree.json: "levels" must be a non-empty array.';
  }
  if (data.leaf_count > 0 && (!Array.isArray(data.levels[0]) || data.levels[0].length !== data.leaf_count)) {
    return 'tree.json: levels[0] length must equal leaf_count.';
  }
  for (let l = 0; l < data.levels.length; l++) {
    const lvl = data.levels[l];
    if (!Array.isArray(lvl) || lvl.length === 0) {
      return `tree.json: levels[${l}] must be a non-empty array.`;
    }
    for (let i = 0; i < lvl.length; i++) {
      const n = lvl[i];
      if (!isPlainObject(n) || !isHex64(n.hash)) {
        return `tree.json: levels[${l}][${i}].hash must be 64-char lowercase hex.`;
      }
      if (n.label !== undefined && typeof n.label !== 'string') {
        return `tree.json: levels[${l}][${i}].label must be a string.`;
      }
      if (n.promoted !== undefined && typeof n.promoted !== 'boolean') {
        return `tree.json: levels[${l}][${i}].promoted must be a boolean.`;
      }
    }
  }
  const top = data.levels[data.levels.length - 1];
  if (top.length !== 1 || top[0].hash !== data.root) {
    return 'tree.json: top level must contain a single root node matching "root".';
  }
  return null;
}

function validateVerifyJson(data) {
  if (!isPlainObject(data)) return 'verify.json must be a JSON object.';
  if (typeof data.ok !== 'boolean') return 'verify.json: "ok" must be a boolean.';
  if (!isHex64(data.root_expected)) return 'verify.json: "root_expected" must be 64-char lowercase hex.';
  if (!isHex64(data.root_actual)) return 'verify.json: "root_actual" must be 64-char lowercase hex.';
  for (const key of ['modified', 'missing', 'added']) {
    if (!Array.isArray(data[key]) || !data[key].every((x) => typeof x === 'string')) {
      return `verify.json: "${key}" must be an array of strings.`;
    }
  }
  if (
    !Array.isArray(data.changed_leaves) ||
    !data.changed_leaves.every((x) => Number.isInteger(x) && x >= 0)
  ) {
    return 'verify.json: "changed_leaves" must be an array of non-negative integers.';
  }
  return null;
}

function validateProofJson(data) {
  if (!isPlainObject(data)) return 'proof.json must be a JSON object.';
  if (typeof data.file !== 'string') return 'proof.json: "file" must be a string.';
  if (!Number.isInteger(data.leaf_index) || data.leaf_index < 0) {
    return 'proof.json: "leaf_index" must be a non-negative integer.';
  }
  if (typeof data.valid !== 'boolean') return 'proof.json: "valid" must be a boolean.';
  if (!Array.isArray(data.steps)) return 'proof.json: "steps" must be an array.';
  for (let i = 0; i < data.steps.length; i++) {
    const s = data.steps[i];
    if (!isPlainObject(s) || !isHex64(s.sibling) || typeof s.sibling_is_left !== 'boolean') {
      return `proof.json: steps[${i}] must have 64-char hex "sibling" and boolean "sibling_is_left".`;
    }
  }
  return null;
}

function detectJsonKind(data) {
  if (!isPlainObject(data)) return null;
  if ('levels' in data || 'leaf_count' in data) return 'tree';
  if ('root_expected' in data || 'changed_leaves' in data) return 'verify';
  if ('steps' in data && 'leaf_index' in data) return 'proof';
  return null;
}

function clearPulses() {
  for (const p of activePulses) {
    pulseGroup.remove(p.mesh);
    p.mesh.material.dispose();
  }
  activePulses = [];
}

function spawnPathPulse(waypoints, colorHex, durationMs = 1350) {
  if (reduceMotion || !waypoints || waypoints.length < 2) return;
  const mat = new THREE.MeshBasicMaterial({
    color: colorHex,
    transparent: true,
    opacity: 0.95
  });
  const mesh = new THREE.Mesh(pulseGeo, mat);
  mesh.position.copy(waypoints[0]);
  pulseGroup.add(mesh);
  activePulses.push({
    mesh,
    waypoints,
    startTime: performance.now(),
    duration: durationMs
  });
}

function clearTreeScene() {
  clearPulses();
  for (const mesh of nodeMeshes) {
    for (let i = mesh.children.length - 1; i >= 0; i--) {
      const child = mesh.children[i];
      if (child.isCSS2DObject && child.element && child.element.parentNode) {
        child.element.parentNode.removeChild(child.element);
      } else {
        if (child.userData.ownedGeometry && child.geometry) child.geometry.dispose();
        if (child.material) child.material.dispose();
      }
      mesh.remove(child);
    }
    if (mesh.material) mesh.material.dispose();
  }
  while (treeGroup.children.length > 0) {
    const obj = treeGroup.children[0];
    if (obj.isLineSegments) {
      obj.geometry.dispose();
      obj.material.dispose();
    }
    treeGroup.remove(obj);
  }
  nodeMeshes = [];
  currentPositions = [];
  hoveredMesh = null;
  selectedMesh = null;
  hideInspector();
}

function hideVerifyUI() {
  verifyBanner.classList.add('hidden');
  verifyPanel.classList.add('hidden');
}

function hideProofUI() {
  proofPanel.classList.add('hidden');
  verifyPanel.classList.remove('stacked');
}

function enterEmptyState() {
  clearTreeScene();
  loadedTree = null;
  loadedVerify = null;
  loadedProof = null;
  updateRootHashBar(null);
  hideVerifyUI();
  hideProofUI();
  emptyGroup.visible = true;
  emptyOverlay.classList.remove('hidden');
  setStatus('');
  updateA11yOutline();
  fitObject(emptyGroup, true);
}

function computeLayout(levels) {
  const levelCount = levels.length;
  const leafCount = Math.max(1, levels[0].length);
  const positions = levels.map((lvl) => new Array(lvl.length));

  const minSpacing = leafCount > 60 ? 2.4 : 3.0;
  const levelHeight = leafCount > 60 ? 4.4 : 3.6;
  const baseY = 2.6;

  if (leafCount === 1) {
    positions[0][0] = new THREE.Vector3(0, baseY, 0);
  } else if (leafCount <= 16) {
    const totalW = (leafCount - 1) * minSpacing;
    for (let i = 0; i < leafCount; i++) {
      positions[0][i] = new THREE.Vector3(-totalW / 2 + i * minSpacing, baseY, 0);
    }
  } else {
    const arcAngle = Math.min(Math.PI * 1.45, 0.75 + (leafCount / 200) * Math.PI * 1.0);
    const radius = Math.max(14, ((leafCount - 1) * minSpacing) / arcAngle);
    for (let i = 0; i < leafCount; i++) {
      const t = i / (leafCount - 1) - 0.5;
      const theta = t * arcAngle;
      positions[0][i] = new THREE.Vector3(
        Math.sin(theta) * radius,
        baseY,
        (Math.cos(theta) - 1) * radius * 0.55
      );
    }
  }

  for (let l = 1; l < levelCount; l++) {
    const y = baseY + l * levelHeight;
    const prev = positions[l - 1];
    const currLen = levels[l].length;
    for (let i = 0; i < currLen; i++) {
      const c0 = prev[i * 2];
      const c1 = prev[i * 2 + 1];
      if (c0 && c1) {
        positions[l][i] = new THREE.Vector3((c0.x + c1.x) * 0.5, y, (c0.z + c1.z) * 0.5);
      } else if (c0) {
        positions[l][i] = new THREE.Vector3(c0.x, y, c0.z);
      } else {
        positions[l][i] = new THREE.Vector3(0, y, 0);
      }
    }
  }

  return positions;
}

function computeVerifySets(levels) {
  const tamperedSet = new Set();
  const ancestorPaths = [];
  if (!loadedVerify || !levels || levels.length === 0) {
    return { tamperedSet, ancestorPaths };
  }
  const levelCount = levels.length;
  for (const leafIdx of loadedVerify.changed_leaves) {
    if (leafIdx < 0 || leafIdx >= levels[0].length) continue;
    const path = [];
    let idx = leafIdx;
    for (let l = 0; l < levelCount; l++) {
      tamperedSet.add(`${l}:${idx}`);
      path.push({ level: l, index: idx });
      idx = Math.floor(idx / 2);
    }
    ancestorPaths.push(path);
  }
  return { tamperedSet, ancestorPaths };
}

function computeProofSets(levels) {
  const proofPathSet = new Set();
  const proofSiblingSet = new Set();
  const proofPath = [];
  let proofLeafKey = null;

  if (!loadedProof || !levels || levels.length === 0) {
    return { proofPathSet, proofSiblingSet, proofPath, proofLeafKey };
  }
  const levelCount = levels.length;
  let idx = loadedProof.leaf_index;
  if (idx < 0 || idx >= levels[0].length) {
    return { proofPathSet, proofSiblingSet, proofPath, proofLeafKey };
  }

  proofLeafKey = `0:${idx}`;
  for (let l = 0; l < levelCount; l++) {
    const key = `${l}:${idx}`;
    proofPathSet.add(key);
    proofPath.push({ level: l, index: idx });

    if (l < levelCount - 1) {
      const lvlLen = levels[l].length;
      const isOddLast = lvlLen % 2 === 1 && idx === lvlLen - 1;
      if (!isOddLast) {
        const sibIdx = idx ^ 1;
        if (sibIdx < lvlLen) {
          proofSiblingSet.add(`${l}:${sibIdx}`);
        }
      }
      idx = Math.floor(idx / 2);
    }
  }
  return { proofPathSet, proofSiblingSet, proofPath, proofLeafKey };
}

function getNodeAppearance(level, levelCount, isPromoted, flags) {
  const isRoot = level === levelCount - 1;
  const isLeaf = level === 0;
  let color = 0x858a92;
  let kind = isRoot ? 'Root' : isLeaf ? 'Leaf' : isPromoted ? 'Promoted Node' : 'Internal Node';

  if (flags.isTampered) {
    color = 0xe5484d;
    kind = isLeaf ? 'Modified Leaf' : isRoot ? 'Tampered Root' : 'Tampered Ancestor';
  } else if (flags.isProofLeaf) {
    color = 0x7296a2;
    kind = 'Proof Leaf';
  } else if (flags.isProofSibling) {
    color = 0xa18a58;
    kind = 'Proof Sibling';
  } else if (flags.isProofPath) {
    color = 0x9481a8;
    kind = isRoot ? 'Proof Root' : 'Proof Path';
  } else if (isRoot) {
    color = 0xe0a030;
  }

  return {
    color,
    radius: isRoot ? 0.98 : isLeaf ? 0.3 : 0.62,
    geometry: isRoot ? ringGeo : isLeaf ? leafGeo : ringGeo,
    kind
  };
}

function renderTree(data, flyIn = true, pulseMode = null) {
  clearTreeScene();
  emptyGroup.visible = false;
  emptyOverlay.classList.add('hidden');

  const levels = data.levels;
  updateRootHashBar(data.root);
  const levelCount = levels.length;
  const leafCount = levels[0].length;
  const positions = computeLayout(levels);
  currentPositions = positions;

  const { tamperedSet, ancestorPaths } = computeVerifySets(levels);
  const { proofPathSet, proofSiblingSet, proofPath, proofLeafKey } = computeProofSets(levels);

  const normalEdgeVerts = [];
  const highlightEdgeVerts = [];
  const tamperedEdgeVerts = [];
  const compactLabels = leafCount > 28;
  const levelMeshes = levels.map(() => []);

  for (let l = 0; l < levelCount; l++) {
    const lvlNodes = levels[l];
    for (let i = 0; i < lvlNodes.length; i++) {
      const node = lvlNodes[i];
      const pos = positions[l][i];
      const key = `${l}:${i}`;
      const isPromoted = Boolean(node.promoted);

      const flags = {
        isTampered: tamperedSet.has(key),
        isProofLeaf: key === proofLeafKey,
        isProofSibling: proofSiblingSet.has(key),
        isProofPath: proofPathSet.has(key)
      };

      const look = getNodeAppearance(l, levelCount, isPromoted, flags);

      const mat = new THREE.MeshBasicMaterial({
        color: look.color,
        side: THREE.DoubleSide
      });
      if (isPromoted) {
        mat.transparent = true;
        mat.opacity = 0;
        mat.colorWrite = false;
        mat.depthWrite = false;
      }

      const mesh = new THREE.Mesh(look.geometry, mat);
      mesh.position.copy(pos);
      mesh.scale.setScalar(look.radius);
      mesh.userData = {
        level: l,
        index: i,
        hash: node.hash,
        label: node.label || '',
        promoted: isPromoted,
        kind: look.kind,
        baseScale: look.radius
      };

      if (isPromoted) {
        const points = [];
        for (let step = 0; step <= 48; step++) {
          const angle = (step / 48) * Math.PI * 2;
          points.push(new THREE.Vector3(Math.cos(angle) * 0.72, Math.sin(angle) * 0.72, 0));
        }
        const dashedGeometry = new THREE.BufferGeometry().setFromPoints(points);
        const dashedRing = new THREE.Line(
          dashedGeometry,
          new THREE.LineDashedMaterial({ color: look.color, dashSize: 0.18, gapSize: 0.12 })
        );
        dashedRing.computeLineDistances();
        dashedRing.userData.ownedGeometry = true;
        mesh.add(dashedRing);
      }

      const hashDiv = document.createElement('div');
      hashDiv.className = compactLabels ? 'node-hash-label compact' : 'node-hash-label';
      if (flags.isTampered) hashDiv.classList.add('tampered');
      else if (flags.isProofLeaf) hashDiv.classList.add('proof-leaf');
      else if (flags.isProofSibling) hashDiv.classList.add('proof-sibling');
      else if (flags.isProofPath) hashDiv.classList.add('proof-path');
      hashDiv.textContent = node.hash.slice(0, 8);
      const hashLabel = new CSS2DObject(hashDiv);
      hashLabel.position.set(0, l === 0 ? 1.45 : 1.2, 0);
      mesh.add(hashLabel);

      treeGroup.add(mesh);
      nodeMeshes.push(mesh);
      levelMeshes[l].push(mesh);

      if (l === 0 && node.label) {
        const div = document.createElement('div');
        div.className = compactLabels ? 'leaf-label compact' : 'leaf-label';
        let labelText = node.label;
        if (flags.isTampered) {
          div.classList.add('tampered');
          labelText = `[!] ${labelText}`;
        } else if (flags.isProofLeaf) {
          div.classList.add('proof-target');
          labelText = `[PROOF] ${labelText}`;
        }
        div.textContent = labelText;
        const labelObj = new CSS2DObject(div);
        labelObj.position.set(0, -1.9, 0);
        mesh.add(labelObj);
      }

      // A promoted odd node has no combining edge to draw.
      if (l > 0 && positions[l - 1][i * 2 + 1]) {
        for (let c = 0; c < 2; c++) {
          const childIdx = i * 2 + c;
          const childPos = positions[l - 1][childIdx];
          if (!childPos) continue;
          const childKey = `${l - 1}:${childIdx}`;
          if (flags.isTampered && tamperedSet.has(childKey)) {
            tamperedEdgeVerts.push(pos.x, pos.y, pos.z, childPos.x, childPos.y, childPos.z);
          } else if (proofPathSet.has(key) && proofPathSet.has(childKey)) {
            highlightEdgeVerts.push(pos.x, pos.y, pos.z, childPos.x, childPos.y, childPos.z);
          } else {
            normalEdgeVerts.push(pos.x, pos.y, pos.z, childPos.x, childPos.y, childPos.z);
          }
        }
      }
    }
  }

  const minX = Math.min(...positions.flatMap(p => p.map(v => v.x)));
  const labelX = minX - 4.2;

  for (let l = 0; l < levelCount; l++) {
    const y = positions[l][0].y;
    const div = document.createElement('div');
    div.className = 'level-label';
    div.textContent = l === levelCount - 1 ? 'root' : l === 0 ? 'L0 · leaves' : `L${l}`;
    const label = new CSS2DObject(div);
    label.position.set(labelX, y, 0);
    treeGroup.add(label);
  }

  const addEdges = (verts) => {
    if (verts.length === 0) return;
    const geo = new THREE.BufferGeometry();
    geo.setAttribute('position', new THREE.Float32BufferAttribute(verts, 3));
    const mat = new THREE.LineBasicMaterial({ color: 0x3a3d42 });
    treeGroup.add(new THREE.LineSegments(geo, mat));
  };

  addEdges(normalEdgeVerts);
  addEdges(highlightEdgeVerts);
  addEdges(tamperedEdgeVerts);

  if (flyIn) fitObject(treeGroup, true);
  updateStatusSummary();
  updateA11yOutline();

  // Trigger upward pulse animations
  if (pulseMode === 'proof' && proofPath.length > 1) {
    const waypoints = proofPath.map((n) => positions[n.level][n.index].clone());
    spawnPathPulse(waypoints, 0x7296a2, 1400);
  } else if (pulseMode === 'verify' && ancestorPaths.length > 0) {
    for (const path of ancestorPaths) {
      const waypoints = path.map((n) => positions[n.level][n.index].clone());
      spawnPathPulse(waypoints, 0xe5484d, 1450);
    }
  }
}

function updateVerifyUI(data) {
  verifyBadge.textContent = data.ok ? 'OK' : 'TAMPERED';
  verifyBadge.className = data.ok ? 'badge ok' : 'badge tampered';
  verifyRootExpected.textContent = shortenHash(data.root_expected);
  verifyRootActual.textContent = shortenHash(data.root_actual);
  verifyBanner.classList.remove('hidden');

  while (verifyLists.firstChild) verifyLists.removeChild(verifyLists.firstChild);

  const sections = [
    { title: 'Modified', items: data.modified, cls: 'mod' },
    { title: 'Missing', items: data.missing, cls: 'miss' },
    { title: 'Added', items: data.added, cls: 'add' }
  ];

  let hasAny = false;
  for (const sec of sections) {
    if (sec.items.length === 0) continue;
    hasAny = true;
    const group = document.createElement('div');
    const h = document.createElement('div');
    h.className = 'detail-group-title';
    h.textContent = `${sec.title} (${sec.items.length})`;
    group.appendChild(h);

    const ul = document.createElement('ul');
    ul.className = 'detail-file-list';
    for (const file of sec.items) {
      const li = document.createElement('li');
      li.className = sec.cls;
      li.textContent = file;
      ul.appendChild(li);
    }
    group.appendChild(ul);
    verifyLists.appendChild(group);
  }

  if (!hasAny) {
    const p = document.createElement('p');
    p.className = 'proof-meta';
    p.textContent = 'No modified, missing, or added files.';
    verifyLists.appendChild(p);
  }

  verifyPanel.classList.remove('hidden');
  verifyPanel.classList.toggle('stacked', !proofPanel.classList.contains('hidden'));
}

function updateProofUI(data) {
  proofBadge.textContent = data.valid ? 'VALID' : 'INVALID';
  proofBadge.className = data.valid ? 'badge ok' : 'badge tampered';
  proofTargetMeta.textContent = `File: ${data.file} · Leaf #${data.leaf_index} · ${data.steps.length} steps`;

  while (proofStepsList.firstChild) proofStepsList.removeChild(proofStepsList.firstChild);

  data.steps.forEach((step, idx) => {
    const li = document.createElement('li');
    li.className = 'proof-step-item';

    const dir = document.createElement('span');
    dir.className = 'proof-step-dir';
    dir.textContent = `${idx + 1}. ${step.sibling_is_left ? 'L' : 'R'}`;

    const hashSpan = document.createElement('code');
    hashSpan.className = 'proof-step-hash';
    hashSpan.textContent = shortenHash(step.sibling);
    hashSpan.title = step.sibling;

    li.appendChild(dir);
    li.appendChild(hashSpan);
    proofStepsList.appendChild(li);
  });

  proofPanel.classList.remove('hidden');
  verifyPanel.classList.toggle('stacked', !verifyPanel.classList.contains('hidden'));
}

function updateStatusSummary() {
  const parts = [];
  if (loadedTree) {
    const n = loadedTree.leaf_count;
    parts.push(`${n} ${n === 1 ? 'leaf' : 'leaves'}, ${loadedTree.levels.length} levels`);
  }
  if (loadedVerify) {
    parts.push(
      loadedVerify.ok
        ? 'verify: OK'
        : `verify: ${loadedVerify.modified.length} modified, ${loadedVerify.missing.length} missing`
    );
  }
  if (loadedProof) {
    parts.push(`proof (${loadedProof.file}): ${loadedProof.valid ? 'valid' : 'invalid'}`);
  }
  setStatus(parts.join(' · '));
}

function validateLoadedReferences(verifyData = null, proofData = null) {
  if (!loadedTree) return { ok: true, issues: [] };

  const issues = [];
  const leafCount = loadedTree.leaf_count;

  const proof = proofData || loadedProof;
  if (proof) {
    if (proof.leaf_index >= leafCount) {
      issues.push(`proof.json leaf_index ${proof.leaf_index} is outside the tree (leaf_count ${leafCount}).`);
    } else {
      let index = proof.leaf_index;
      let expectedSteps = 0;
      for (let level = 0; level < loadedTree.levels.length - 1; level++) {
        const width = loadedTree.levels[level].length;
        const promoted = width % 2 === 1 && index === width - 1;
        if (!promoted) expectedSteps++;
        index = Math.floor(index / 2);
      }
      if (proof.steps.length !== expectedSteps) {
        issues.push(
          `proof.json has ${proof.steps.length} steps; this leaf and tree depth require ${expectedSteps}.`
        );
      }
    }
  }

  const verify = verifyData || loadedVerify;
  if (verify) {
    for (const index of verify.changed_leaves) {
      if (index >= leafCount) {
        issues.push(`verify.json changed_leaves index ${index} is outside the tree (leaf_count ${leafCount}).`);
      }
    }
  }

  return { ok: issues.length === 0, issues };
}

function applyJsonData(data, expectedKind = null) {
  const kind = expectedKind || detectJsonKind(data);
  if (!kind) {
    showError('Unrecognized JSON format. Expected tree.json, verify.json, or proof.json from CONTRACT.md.');
    return;
  }

  if (kind === 'tree') {
    const err = validateTreeJson(data);
    if (err) return showError(err);
    hideError();
    loadedTree = data;
    loadedVerify = null;
    loadedProof = null;
    hideVerifyUI();
    hideProofUI();
    renderTree(loadedTree, true, null);
  } else if (kind === 'verify') {
    const err = validateVerifyJson(data);
    if (err) return showError(err);
    if (!loadedTree) {
      showError('Load tree.json first, so there is something to highlight');
      return;
    }
    const validation = validateLoadedReferences(data, null);
    if (!validation.ok) {
      hideVerifyUI();
      hideProofUI();
      showError(validation.issues.join(' '));
      renderTree(loadedTree, false, null);
      return;
    }
    hideError();
    loadedVerify = data;
    updateVerifyUI(data);
    renderTree(loadedTree, false, 'verify');
  } else if (kind === 'proof') {
    const err = validateProofJson(data);
    if (err) return showError(err);
    if (!loadedTree) {
      showError('Load tree.json first, so there is something to highlight');
      return;
    }
    const validation = validateLoadedReferences(null, data);
    if (!validation.ok) {
      hideVerifyUI();
      hideProofUI();
      showError(validation.issues.join(' '));
      renderTree(loadedTree, false, null);
      return;
    }
    hideError();
    loadedProof = data;
    updateProofUI(data);
    renderTree(loadedTree, false, 'proof');
  }
}

function updateA11yOutline() {
  while (a11yContent.firstChild) a11yContent.removeChild(a11yContent.firstChild);

  if (!loadedTree) {
    const p = document.createElement('p');
    p.textContent = 'No tree loaded. Load sample or drop tree.json.';
    a11yContent.appendChild(p);
    return;
  }

  const ul = document.createElement('ul');
  ul.className = 'a11y-list';

  for (let l = loadedTree.levels.length - 1; l >= 0; l--) {
    const lvl = loadedTree.levels[l];
    for (let i = 0; i < lvl.length; i++) {
      const node = lvl[i];
      const li = document.createElement('li');
      const role = l === loadedTree.levels.length - 1 ? 'Root' : l === 0 ? 'Leaf' : 'Internal';
      const parts = [`L${l}[${i}] ${role}`];
      if (node.label) parts.push(`(${node.label})`);
      if (node.promoted) parts.push('[Promoted]');
      parts.push(shortenHash(node.hash));
      li.textContent = parts.join(' ');
      ul.appendChild(li);
    }
  }

  if (loadedProof) {
    const headerLi = document.createElement('li');
    headerLi.textContent = `--- Proof (${loadedProof.file}, leaf ${loadedProof.leaf_index}, ${loadedProof.valid ? 'VALID' : 'INVALID'}) ---`;
    ul.appendChild(headerLi);
    loadedProof.steps.forEach((s, idx) => {
      const li = document.createElement('li');
      li.textContent = `Step ${idx + 1}: ${s.sibling_is_left ? 'Left' : 'Right'} ${shortenHash(s.sibling)}`;
      ul.appendChild(li);
    });
  }

  a11yContent.appendChild(ul);
}

function fitObject(obj, flyIn = false) {
  const box = new THREE.Box3().setFromObject(obj);
  if (box.isEmpty()) return;

  const center = new THREE.Vector3();
  const size = new THREE.Vector3();
  box.getCenter(center);
  box.getSize(size);

  const maxDim = Math.max(size.x, size.y, size.z, 6);
  const fovRad = THREE.MathUtils.degToRad(camera.fov);
  const dist = (maxDim * 0.62) / Math.tan(fovRad / 2);

  const targetPos = new THREE.Vector3(center.x, center.y + size.y * 0.08, center.z + dist * 1.15);
  targetPos.y = Math.max(targetPos.y, center.y + maxDim * 0.28);

  if (flyIn && !reduceMotion) {
    const startPos = targetPos.clone().add(new THREE.Vector3(0, maxDim * 0.35, dist * 0.65));
    camera.position.copy(startPos);
    controls.target.copy(center);
    cameraAnim = {
      startTime: performance.now(),
      duration: 1100,
      fromPos: startPos,
      toPos: targetPos,
      fromTarget: center.clone(),
      toTarget: center.clone()
    };
  } else if (reduceMotion) {
    cameraAnim = null;
    camera.position.copy(targetPos);
    controls.target.copy(center);
  } else {
    cameraAnim = {
      startTime: performance.now(),
      duration: 650,
      fromPos: camera.position.clone(),
      toPos: targetPos,
      fromTarget: controls.target.clone(),
      toTarget: center.clone()
    };
  }
}

function focusNode(mesh) {
  const pos = mesh.position.clone();
  const dir = camera.position.clone().sub(controls.target);
  if (dir.lengthSq() < 0.01) dir.set(0, 2, 6);
  dir.normalize();
  const focusDist = Math.max(5.5, mesh.userData.baseScale * 9);
  const toPos = pos.clone().addScaledVector(dir, focusDist);
  toPos.y = Math.max(toPos.y, pos.y + 1.4);

  if (reduceMotion) {
    cameraAnim = null;
    camera.position.copy(toPos);
    controls.target.copy(pos);
    return;
  }

  cameraAnim = {
    startTime: performance.now(),
    duration: 600,
    fromPos: camera.position.clone(),
    toPos,
    fromTarget: controls.target.clone(),
    toTarget: pos
  };
}

function showInspector(mesh) {
  const d = mesh.userData;
  inspectorKind.textContent = d.kind;
  inspectorKind.className = 'badge';
  if (d.kind.includes('Tampered') || d.kind.includes('Modified')) inspectorKind.classList.add('tampered');
  else if (d.kind.includes('Proof')) inspectorKind.classList.add('proof-path');
  else if (d.promoted) inspectorKind.classList.add('promoted');
  else if (d.kind === 'Root') inspectorKind.classList.add('root');

  inspectorLevel.textContent = String(d.level);
  inspectorIndex.textContent = String(d.index);
  inspectorPromoted.textContent = d.promoted ? 'Yes (odd-node)' : 'No';

  if (d.label) {
    inspectorLabelKey.classList.remove('hidden');
    inspectorLabel.classList.remove('hidden');
    inspectorLabel.textContent = d.label;
  } else {
    inspectorLabelKey.classList.add('hidden');
    inspectorLabel.classList.add('hidden');
    inspectorLabel.textContent = '';
  }

  inspectorHash.textContent = shortenHash(d.hash);
  inspectorHash.title = d.hash;
  inspectorHash.dataset.fullHash = d.hash;
  copyHashBtn.textContent = 'Copy';

  inspectorPanel.classList.remove('hidden');
}

function hideInspector() {
  inspectorPanel.classList.add('hidden');
}

function updateNodeHighlights() {
  for (const mesh of nodeMeshes) {
    const isSelected = mesh === selectedMesh;
    const isHovered = mesh === hoveredMesh;
    const base = mesh.userData.baseScale;
    const targetScale = isSelected ? base * 1.32 : isHovered ? base * 1.18 : base;
    mesh.scale.setScalar(targetScale);

    if (isSelected && !mesh.userData.selectionOutline) {
      const outline = new THREE.Mesh(
        selectionRingGeo,
        new THREE.MeshBasicMaterial({ color: 0xe0a030, side: THREE.DoubleSide })
      );
      outline.scale.setScalar(mesh.userData.level === 0 ? 1.35 : 1.05);
      mesh.userData.selectionOutline = outline;
      mesh.add(outline);
    } else if (!isSelected && mesh.userData.selectionOutline) {
      const outline = mesh.userData.selectionOutline;
      mesh.remove(outline);
      outline.material.dispose();
      mesh.userData.selectionOutline = null;
    }
  }
}

function pickNode(clientX, clientY) {
  const rect = renderer.domElement.getBoundingClientRect();
  pointer.x = ((clientX - rect.left) / rect.width) * 2 - 1;
  pointer.y = -((clientY - rect.top) / rect.height) * 2 + 1;
  raycaster.setFromCamera(pointer, camera);
  const hits = raycaster.intersectObjects(nodeMeshes, false);
  return hits.length > 0 ? hits[0].object : null;
}

// Drag-and-drop anywhere on the scene
let dragDepth = 0;

window.addEventListener('dragenter', (e) => {
  e.preventDefault();
  dragDepth++;
  dropOverlay.classList.remove('hidden');
});

window.addEventListener('dragover', (e) => {
  e.preventDefault();
});

window.addEventListener('dragleave', (e) => {
  e.preventDefault();
  dragDepth = Math.max(0, dragDepth - 1);
  if (dragDepth === 0) dropOverlay.classList.add('hidden');
});

window.addEventListener('drop', async (e) => {
  e.preventDefault();
  dragDepth = 0;
  dropOverlay.classList.add('hidden');

  const files = e.dataTransfer && e.dataTransfer.files ? Array.from(e.dataTransfer.files) : [];
  if (files.length === 0) return;

  for (const file of files) {
    try {
      const text = await file.text();
      const data = JSON.parse(text);
      applyJsonData(data, null);
    } catch (err) {
      showError(`Could not load "${file.name}": ${err.message}`);
    }
  }
});

// Pointer events
renderer.domElement.addEventListener('pointermove', (e) => {
  const hit = pickNode(e.clientX, e.clientY);
  if (hit !== hoveredMesh) {
    hoveredMesh = hit;
    renderer.domElement.style.cursor = hit ? 'pointer' : 'grab';
    updateNodeHighlights();
  }
});

renderer.domElement.addEventListener('pointerdown', (e) => {
  pointerDownPos = { x: e.clientX, y: e.clientY };
  cameraAnim = null;
});

renderer.domElement.addEventListener('pointerup', (e) => {
  const dx = e.clientX - pointerDownPos.x;
  const dy = e.clientY - pointerDownPos.y;
  if (dx * dx + dy * dy > 25) return;

  const hit = pickNode(e.clientX, e.clientY);
  if (hit) {
    selectedMesh = hit;
    updateNodeHighlights();
    showInspector(hit);
    focusNode(hit);
  } else if (selectedMesh) {
    selectedMesh = null;
    updateNodeHighlights();
    hideInspector();
  }
});

renderer.domElement.addEventListener('wheel', () => {
  cameraAnim = null;
}, { passive: true });

// Keyboard navigation
window.addEventListener('keydown', (e) => {
  if (e.target && (e.target.tagName === 'INPUT' || e.target.tagName === 'TEXTAREA')) return;
  const key = e.key.toLowerCase();
  pressedKeys.add(key);
  if (key === 'r') {
    fitObject(loadedTree ? treeGroup : emptyGroup, false);
  }
});

window.addEventListener('keyup', (e) => {
  pressedKeys.delete(e.key.toLowerCase());
});

function handleKeyboardNav(dt) {
  if (pressedKeys.size === 0) return;
  const panSpeed = 16 * dt;
  const forward = new THREE.Vector3();
  camera.getWorldDirection(forward);
  forward.y = 0;
  if (forward.lengthSq() > 0) forward.normalize();
  const right = new THREE.Vector3().crossVectors(forward, camera.up).normalize();

  const offset = new THREE.Vector3();
  if (pressedKeys.has('w')) offset.addScaledVector(forward, panSpeed);
  if (pressedKeys.has('s')) offset.addScaledVector(forward, -panSpeed);
  if (pressedKeys.has('d')) offset.addScaledVector(right, panSpeed);
  if (pressedKeys.has('a')) offset.addScaledVector(right, -panSpeed);

  if (offset.lengthSq() > 0) {
    cameraAnim = null;
    camera.position.add(offset);
    controls.target.add(offset);
  }

  if (pressedKeys.has('=') || pressedKeys.has('+')) {
    cameraAnim = null;
    camera.position.addScaledVector(controls.target.clone().sub(camera.position), 1.5 * dt);
  }
  if (pressedKeys.has('-')) {
    cameraAnim = null;
    camera.position.addScaledVector(controls.target.clone().sub(camera.position), -1.5 * dt);
  }
}

// File input & button handlers
async function loadSampleTree() {
  try {
    setStatus('Loading sample/tree.json...');
    const res = await fetch('./sample/tree.json');
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const data = await res.json();
    applyJsonData(data, 'tree');
  } catch (err) {
    setStatus('');
    if (window.location.protocol === 'file:') {
      showError('Serve this folder from ui/ with `python -m http.server`, then open http://localhost:8000/.');
    } else {
      showError(`Could not fetch sample/tree.json (${err.message}). Use the file buttons or drag-and-drop.`);
    }
  }
}

function bindFileInput(inputEl, expectedKind) {
  inputEl.addEventListener('change', async (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    try {
      const text = await file.text();
      const data = JSON.parse(text);
      applyJsonData(data, expectedKind);
    } catch (err) {
      showError(`Invalid JSON in "${file.name}": ${err.message}`);
    } finally {
      inputEl.value = '';
    }
  });
}

bindFileInput(fileTreeInput, 'tree');
bindFileInput(fileVerifyInput, 'verify');
bindFileInput(fileProofInput, 'proof');

loadSampleBtn.addEventListener('click', loadSampleTree);
resetCamBtn.addEventListener('click', () => fitObject(loadedTree ? treeGroup : emptyGroup, false));
clearBtn.addEventListener('click', enterEmptyState);
closeVerifyBannerBtn.addEventListener('click', () => verifyBanner.classList.add('hidden'));
closeVerifyPanelBtn.addEventListener('click', () => {
  verifyPanel.classList.add('hidden');
});
closeProofPanelBtn.addEventListener('click', hideProofUI);
closeInspectorBtn.addEventListener('click', () => {
  selectedMesh = null;
  updateNodeHighlights();
  hideInspector();
});

copyHashBtn.addEventListener('click', async () => {
  const full = inspectorHash.dataset.fullHash || '';
  if (!full) return;
  try {
    await navigator.clipboard.writeText(full);
    copyHashBtn.textContent = 'Copied!';
    setTimeout(() => {
      copyHashBtn.textContent = 'Copy';
    }, 1400);
  } catch {
    copyHashBtn.textContent = 'Failed';
  }
});

copyRootHashBtn.addEventListener('click', async () => {
  const full = rootHashValue.textContent;
  if (!full) return;
  try {
    await navigator.clipboard.writeText(full);
    copyRootHashBtn.textContent = 'Copied!';
    setTimeout(() => {
      copyRootHashBtn.textContent = 'Copy';
    }, 1400);
  } catch {
    copyRootHashBtn.textContent = 'Failed';
  }
});

window.addEventListener('resize', () => {
  camera.aspect = window.innerWidth / window.innerHeight;
  camera.updateProjectionMatrix();
  renderer.setSize(window.innerWidth, window.innerHeight);
  labelRenderer.setSize(window.innerWidth, window.innerHeight);
});

// Animation loop (pauses when tab is hidden)
let lastTime = performance.now();
let rafId = null;

function animate(now) {
  if (document.hidden) {
    rafId = null;
    return;
  }
  rafId = requestAnimationFrame(animate);
  const dt = Math.min(0.05, (now - lastTime) / 1000);
  lastTime = now;

  if (!reduceMotion) {
    particles.rotation.y += dt * 0.015;
    if (emptyGroup.visible) {
      emptyGroup.rotation.y += dt * 0.18;
      emptyGroup.position.y = Math.sin(now * 0.0014) * 0.25;
    }
  }

  // Upward path pulses (proof / verify)
  for (let i = activePulses.length - 1; i >= 0; i--) {
    const p = activePulses[i];
    const progress = (now - p.startTime) / p.duration;
    if (progress >= 1) {
      pulseGroup.remove(p.mesh);
      p.mesh.material.dispose();
      activePulses.splice(i, 1);
      continue;
    }
    const segs = p.waypoints.length - 1;
    const scaled = progress * segs;
    const idx = Math.min(segs - 1, Math.floor(scaled));
    const frac = scaled - idx;
    p.mesh.position.lerpVectors(p.waypoints[idx], p.waypoints[idx + 1], frac);
    const scalePulse = 1 + 0.35 * Math.sin(now * 0.015);
    p.mesh.scale.setScalar(scalePulse);
    p.mesh.material.opacity = progress > 0.85 ? (1 - progress) / 0.15 : 0.95;
  }

  if (cameraAnim) {
    const t = Math.min(1, (now - cameraAnim.startTime) / cameraAnim.duration);
    const ease = 1 - Math.pow(1 - t, 3);
    camera.position.lerpVectors(cameraAnim.fromPos, cameraAnim.toPos, ease);
    controls.target.lerpVectors(cameraAnim.fromTarget, cameraAnim.toTarget, ease);
    if (t >= 1) cameraAnim = null;
  }

  handleKeyboardNav(dt);
  controls.update();
  renderer.render(scene, camera);
  labelRenderer.render(scene, camera);
}

document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    if (rafId !== null) {
      cancelAnimationFrame(rafId);
      rafId = null;
    }
  } else if (rafId === null) {
    lastTime = performance.now();
    rafId = requestAnimationFrame(animate);
  }
});

rafId = requestAnimationFrame(animate);
enterEmptyState();
