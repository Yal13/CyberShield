
import * as THREE from "https://cdn.jsdelivr.net/npm/three@0.160.0/build/three.module.js";

// ===================================
// CYBERSHIELD 3D GLOBE INITIALIZATION
// ===================================

const canvas = document.getElementById("earthCanvas");

if (!canvas) {
    console.error("Earth canvas not found!");
} else {

    const scene = new THREE.Scene();

    const camera = new THREE.PerspectiveCamera(
        45,
        1,
        0.1,
        100
    );

    camera.position.z = 3.2;

    const renderer = new THREE.WebGLRenderer({
        canvas: canvas,
        antialias: true,
        alpha: true
    });

    renderer.setPixelRatio(
        Math.min(window.devicePixelRatio, 2)
    );

    // ===================================
    // LIGHTING
    // ===================================

    const ambientLight = new THREE.AmbientLight(
        0xffffff,
        1.5
    );

    scene.add(ambientLight);

    const sunlight = new THREE.DirectionalLight(
        0xffffff,
        2.5
    );

    sunlight.position.set(5, 3, 5);
    scene.add(sunlight);

    // ===================================
    // EARTH CREATION
    // ===================================

    const earthGeometry = new THREE.SphereGeometry(
        1,
        64,
        64
    );

    const earthMaterial = new THREE.MeshStandardMaterial({
        color: 0x1764a0,
        roughness: 1,
        metalness: 0.1
    });

    const earth = new THREE.Mesh(
        earthGeometry,
        earthMaterial
    );

    scene.add(earth);

    // Load Earth texture
    const textureLoader = new THREE.TextureLoader();

    textureLoader.load(
        "https://threejs.org/examples/textures/planets/earth_atmos_2048.jpg",

        (texture) => {
            earthMaterial.map = texture;
            earthMaterial.color.set(0xffffff);
            earthMaterial.needsUpdate = true;
        },

        undefined,

        (error) => {
            console.error(
                "Earth texture could not load:",
                error
            );
        }
    );

    // ===================================
    // BLUE ATMOSPHERE
    // ===================================

    const atmosphereGeometry = new THREE.SphereGeometry(
        1.08,
        64,
        64
    );

    const atmosphereMaterial = new THREE.MeshBasicMaterial({
        color: 0x00aaff,
        transparent: true,
        opacity: 0.16,
        side: THREE.BackSide
    });

    const atmosphere = new THREE.Mesh(
        atmosphereGeometry,
        atmosphereMaterial
    );

    scene.add(atmosphere);

    // ===================================
    // STAR FIELD
    // ===================================

    const starGeometry = new THREE.BufferGeometry();

    const starPositions = [];

    for (let i = 0; i < 1200; i++) {

        starPositions.push(
            (Math.random() - 0.5) * 18,
            (Math.random() - 0.5) * 18,
            (Math.random() - 0.5) * 18
        );

    }

    starGeometry.setAttribute(
        "position",
        new THREE.Float32BufferAttribute(
            starPositions,
            3
        )
    );

    const starMaterial = new THREE.PointsMaterial({
        color: 0x8bdcff,
        size: 0.018
    });

    const stars = new THREE.Points(
        starGeometry,
        starMaterial
    );

    scene.add(stars);

    // ===================================
    // LATITUDE AND LONGITUDE CONVERSION
    // ===================================

    function getPosition(lat, lon, radius = 1.015) {

        const phi = (90 - lat) * Math.PI / 180;

        const theta = (lon + 180) * Math.PI / 180;

        return new THREE.Vector3(
            -radius * Math.sin(phi) * Math.cos(theta),
            radius * Math.cos(phi),
            radius * Math.sin(phi) * Math.sin(theta)
        );

    }

    // ===================================
    // SIMULATED THREAT LOCATIONS
    // ===================================

    const locations = [
        { lat: 20.59, lon: 78.96 },
        { lat: 40.71, lon: -74.00 },
        { lat: 51.50, lon: -0.12 },
        { lat: 35.67, lon: 139.65 },
        { lat: -33.86, lon: 151.20 }
    ];

    const globeMarkers = [];

    const dataPackets = [];

    // ===================================
    // CREATE THREAT MARKERS AND ARCS
    // ===================================

    locations.forEach((location, index) => {

        const position = getPosition(
            location.lat,
            location.lon
        );

        // Threat marker
        const markerGeometry = new THREE.SphereGeometry(
            0.025,
            16,
            16
        );

        const markerMaterial = new THREE.MeshBasicMaterial({
            color: index === 0 ? 0xff304f : 0x00eaff
        });

        const marker = new THREE.Mesh(
            markerGeometry,
            markerMaterial
        );

        marker.position.copy(position);

        earth.add(marker);

        globeMarkers.push(marker);

        // Connection arc
        const start = getPosition(
            location.lat,
            location.lon,
            1.01
        );

        const end = getPosition(
            locations[(index + 1) % locations.length].lat,
            locations[(index + 1) % locations.length].lon,
            1.01
        );

        const middle = start.clone()
            .add(end)
            .multiplyScalar(0.5);

        middle.normalize().multiplyScalar(1.45);

        const curve = new THREE.QuadraticBezierCurve3(
            start,
            middle,
            end
        );

        const arcGeometry = new THREE.TubeGeometry(
            curve,
            40,
            0.004,
            8,
            false
        );

        const arcMaterial = new THREE.MeshBasicMaterial({
            color: 0x00dfff,
            transparent: true,
            opacity: 0.75
        });

        const arc = new THREE.Mesh(
            arcGeometry,
            arcMaterial
        );

        earth.add(arc);

        // ===================================
        // ANIMATED DATA PACKET
        // ===================================

        const packetGeometry = new THREE.SphereGeometry(
            0.018,
            12,
            12
        );

        const packetMaterial = new THREE.MeshBasicMaterial({
            color: 0x00ffff
        });

        const packet = new THREE.Mesh(
            packetGeometry,
            packetMaterial
        );

        earth.add(packet);

        dataPackets.push({
            mesh: packet,
            curve: curve,
            progress: Math.random()
        });

    });

    // ===================================
    // RESPONSIVE CANVAS
    // ===================================

    function resizeGlobe() {

        const width = canvas.clientWidth;
        const height = canvas.clientHeight;

        if (!width || !height) return;

        camera.aspect = width / height;

        camera.updateProjectionMatrix();

        renderer.setSize(
            width,
            height,
            false
        );

    }

    const resizeObserver = new ResizeObserver(
        resizeGlobe
    );

    resizeObserver.observe(canvas);

    resizeGlobe();

    // ===================================
    // INTERACTIVE GLOBE CONTROLS
    // ===================================

    let isDragging = false;

    let previousX = 0;
    let previousY = 0;

    let moved = false;

    // Mouse drag
    canvas.addEventListener(
        "pointerdown",
        (event) => {

            isDragging = true;
            moved = false;

            previousX = event.clientX;
            previousY = event.clientY;

            canvas.setPointerCapture(event.pointerId);

        }
    );

    canvas.addEventListener(
        "pointermove",
        (event) => {

            if (!isDragging) return;

            const deltaX = event.clientX - previousX;
            const deltaY = event.clientY - previousY;

            if (
                Math.abs(deltaX) + Math.abs(deltaY) > 2
            ) {
                moved = true;
            }

            earth.rotation.y += deltaX * 0.006;

            earth.rotation.x += deltaY * 0.006;

            earth.rotation.x = THREE.MathUtils.clamp(
                earth.rotation.x,
                -0.7,
                0.7
            );

            previousX = event.clientX;
            previousY = event.clientY;

        }
    );

    canvas.addEventListener(
        "pointerup",
        () => {
            isDragging = false;
        }
    );

    canvas.addEventListener(
        "pointercancel",
        () => {
            isDragging = false;
        }
    );

    // ===================================
    // MOUSE WHEEL ZOOM
    // ===================================

    canvas.addEventListener(
        "wheel",
        (event) => {

            event.preventDefault();

            camera.position.z += event.deltaY * 0.002;

            camera.position.z = THREE.MathUtils.clamp(
                camera.position.z,
                1.8,
                5
            );

        },
        { passive: false }
    );

    // ===================================
    // THREAT INFORMATION PANEL
    // ===================================

    const threatInfo = document.createElement("div");

    threatInfo.className = "threat-info";

    threatInfo.innerHTML = `
        <strong>CYBERSHIELD THREAT INTELLIGENCE</strong>
        <p>Click a threat marker to inspect simulated activity.</p>
    `;

    canvas.parentElement.appendChild(threatInfo);
    // ===================================
    // LIVE FLASK BACKEND ALERT INTEGRATION
    // ===================================

    const backendFeed = document.createElement("div");

    backendFeed.className = "backend-alert-feed";

    backendFeed.textContent = "Connecting to CyberShield backend...";

    canvas.parentElement.appendChild(backendFeed);

    async function fetchBackendAlerts() {
    const assistantMessage = document.getElementById("robotMessage");

    try {
        const response = await fetch("/api/alerts");

        if (!response.ok) {
            throw new Error("Backend API request failed");
        }

        const data = await response.json();
        const alerts = data.alerts || [];

        // Update the AI Assistant
        if (assistantMessage) {
            const messagePanel = assistantMessage.parentElement;

            if (alerts.length > 0) {
                const threat = alerts[0];

                assistantMessage.textContent =
                    `WARNING! ${threat.threat} detected from IP ${threat.ip_address}. ` +
                    `Severity: ${threat.severity}. ${threat.failed_attempts} failed login attempts detected. ` +
                    "Please investigate the source and review authentication security.";

                messagePanel.classList.add("ai-warning");
                messagePanel.classList.remove("ai-normal");

            } else {
                assistantMessage.textContent =
                    "All clear! No threats detected in the latest security scan. " +
                    "I'm continuously monitoring your system.";

                messagePanel.classList.add("ai-normal");
                messagePanel.classList.remove("ai-warning");
            }
        }

        // Update backend information panel
        if (alerts.length > 0) {
            const firstAlert = alerts[0];

            backendFeed.textContent =
                "● BACKEND CONNECTED\n" +
                "Threats Detected: " + data.threats_detected + "\n" +
                "Total Events: " + data.total_events + "\n" +
                "Failed Logins: " + data.failed_logins + "\n" +
                "Latest Threat: " + firstAlert.threat + "\n" +
                "Source IP: " + firstAlert.ip_address + "\n" +
                "Severity: " + firstAlert.severity;

        } else {
            backendFeed.textContent =
                "● BACKEND CONNECTED\n" +
                "Threats Detected: 0\n" +
                "No active threats detected.";
        }

    } catch (error) {
        console.error("Backend connection error:", error);

        backendFeed.textContent =
            "● BACKEND CONNECTION FAILED\n" +
            "Check Flask server and API.";

        if (assistantMessage) {
            assistantMessage.textContent =
                "I'm unable to reach the security monitoring backend. " +
                "Please check the server connection.";

            assistantMessage.parentElement.classList.remove("ai-warning");
        }
    }
}

// Initial request
fetchBackendAlerts();

// Refresh every 5 seconds
setInterval(fetchBackendAlerts, 5000);

    // Initial API request
    fetchBackendAlerts();

    // Refresh alerts every 5 seconds
    setInterval(fetchBackendAlerts, 5000);



    // ===================================
    // CLICKABLE THREAT MARKERS
    // ===================================

    const raycaster = new THREE.Raycaster();

    const pointer = new THREE.Vector2();

    canvas.addEventListener(
        "click",
        (event) => {

            if (moved) {
                moved = false;
                return;
            }

            const rect = canvas.getBoundingClientRect();

            pointer.x =
                ((event.clientX - rect.left) / rect.width) * 2 - 1;

            pointer.y =
                -((event.clientY - rect.top) / rect.height) * 2 + 1;

            raycaster.setFromCamera(
                pointer,
                camera
            );

            const intersections = raycaster.intersectObjects(
                globeMarkers
            );

            if (intersections.length > 0) {

                const marker = intersections[0].object;

                const index = globeMarkers.indexOf(marker);

                const details = [
                    {
                        city: "India",
                        severity: "HIGH",
                        attack: "Simulated Brute-Force Activity"
                    },
                    {
                        city: "New York",
                        severity: "MEDIUM",
                        attack: "Simulated Network Scan"
                    },
                    {
                        city: "London",
                        severity: "MEDIUM",
                        attack: "Simulated Suspicious Login"
                    },
                    {
                        city: "Tokyo",
                        severity: "LOW",
                        attack: "Simulated Traffic Anomaly"
                    },
                    {
                        city: "Sydney",
                        severity: "LOW",
                        attack: "Simulated Network Activity"
                    }
                ];

                const selected = details[index];

                threatInfo.innerHTML = `
                    <strong>⚠ THREAT LOCATION DETECTED</strong>

                    <p>Location: ${selected.city}</p>

                    <p>
                        Severity:
                        <span>${selected.severity}</span>
                    </p>

                    <p>Activity: ${selected.attack}</p>

                    <small>
                        Demonstration data – not a verified live attack.
                    </small>
                `;

            }

        }
    );

    // ===================================
    // ANIMATION LOOP
    // ===================================

    function animate() {

        requestAnimationFrame(animate);

        // Automatic Earth rotation
        earth.rotation.y += 0.0018;

        atmosphere.rotation.y += 0.0018;

        stars.rotation.y += 0.00015;

        // Threat marker pulse animation
        globeMarkers.forEach((marker, index) => {

            const pulse =
                1 + Math.sin(Date.now() * 0.003 + index) * 0.25;

            marker.scale.setScalar(pulse);

        });

        // Moving data packets
        dataPackets.forEach((packet) => {

            packet.progress += 0.003;

            if (packet.progress >= 1) {
                packet.progress = 0;
            }

            const position = packet.curve.getPoint(
                packet.progress
            );

            packet.mesh.position.copy(position);

        });

        renderer.render(
            scene,
            camera
        );

    }

    animate();

}
