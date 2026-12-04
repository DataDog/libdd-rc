// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

// A standalone e2e sample: drives the datadog:x509/client WIT component
// (built by scripts/wit/build.sh) against the staging RC x509 platform over
// a real websocket. The Java counterpart of scripts/wit/e2e.mjs; pattern from
// the libdatadog remote-config component POC's Java host (worktree ban-wit).
//
// Deliberately simple: no AOT compile, no publishing, interpreter path.

plugins {
    java
    application
    id("com.google.protobuf") version "0.9.5"
}

val typewireVersion = "0.0.1" // io.roastedroot; matches the libdatadog POC
val endiveVersion = "1.3.0"   // resolves typewire's 1.2.0 up, per the POC note

dependencies {
    implementation("io.roastedroot:typewire-runtime:$typewireVersion")
    implementation("io.roastedroot:typewire-parser:$typewireVersion")
    implementation("io.roastedroot:typewire-wasi-p2:$typewireVersion")
    annotationProcessor("io.roastedroot:typewire-bindgen-processor:$typewireVersion")
    implementation("run.endive:runtime:$endiveVersion")

    // The dispatch path only (DispatchRequestPayload / Ping), compiled from
    // the repo's protos; everything else stays opaque bytes.
    implementation("com.google.protobuf:protobuf-java:4.32.1")

    // The JDK's built-in websocket stalls delivering server-pushed frames on
    // this backend (handshake replies flow; anything the delivery edge
    // pushes later never surfaces — verified with the JDK's own transport
    // debug, on JDK 21 and 25, with and without client keepalive pings,
    // while the ws package on Node receives the same pushes fine). This
    // small dependency replaces the JDK transport.
    implementation("org.java-websocket:Java-WebSocket:1.6.0")

    testImplementation("org.junit.jupiter:junit-jupiter:5.12.2")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

tasks.named<Test>("test") {
    useJUnitPlatform()
}

repositories {
    mavenCentral()
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

application {
    mainClass.set("com.datadoghq.rcx509.wit.E2E")
}

// ---------------------------------------------------------------------------
// The @Bindgen processor reads the WIT world from a `wit/` resource on the
// compile classpath (same mechanism as the libdatadog POC's build): the
// guest crate's wit tree (rc-x509.wit plus the vendored WASI deps) is mirrored
// into the build dir before compilation, so guest and host bindings generate
// from one source of truth.
val bindgenWit = layout.buildDirectory.dir("bindgen-wit")
val copyWitForBindgen by tasks.registering(Copy::class) {
    from(projectDir.resolve("../../../../../lib/rc-x509-wasm/wit"))
    into(bindgenWit.map { it.dir("wit") })
}

tasks.named<JavaCompile>("compileJava") {
    dependsOn(copyWitForBindgen)
    classpath += files(bindgenWit)
}

// ---------------------------------------------------------------------------
// Protos: compiled from the repo tree. The srcDir is the proto root, so the
// `rc/...` imports resolve; google/protobuf/* come from protoc's well-known
// includes.
protobuf {
    protoc {
        artifact = "com.google.protobuf:protoc:4.32.1"
    }
}

sourceSets {
    main {
        proto {
            srcDir(projectDir.resolve("../../../../../lib/rc-x509-proto/protos"))
        }
    }
}

// Pass the e2e environment straight through to the application (the sample is
// run under dd-auth, which exports it).
tasks.named<JavaExec>("run") {
    environment(System.getenv())
    if (project.hasProperty("wasm")) {
        systemProperty("rcx509.wasm", project.property("wasm"))
    }
}
