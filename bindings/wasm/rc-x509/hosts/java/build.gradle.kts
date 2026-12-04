// Copyright 2026-Present Datadog, Inc. https://www.datadoghq.com/
// SPDX-License-Identifier: Apache-2.0

plugins {
    java
    application
    id("com.google.protobuf") version "0.9.5"
}

group = "com.datadoghq.rcx509"
version = "0.1.0"

repositories {
    mavenCentral()
}

// Classpath for the Endive build-time AOT compiler CLI (wasm core module -> JVM classes).
val endiveCompilerCli by configurations.creating

// The datadog:x509 component produced by scripts/wit/build.sh. -Pwasm=/path/to.wasm overrides.
val componentWasm = providers.gradleProperty("wasm")
    .map { rootDir.resolve(it) }
    .orElse(rootDir.resolve("../../artifacts/rc-x509.component.wasm"))

// The AOT chain (componentAotCompile): the guest reactor's core module,
// extracted from the component binary by extract-component-core.mjs.
val aotDir = layout.buildDirectory.dir("generated/aot")
val componentCoreWasm = aotDir.map { it.file("rc-x509-core.wasm") }
val componentAotSources = aotDir.map { it.dir("sources") }
val componentAotClasses = aotDir.map { it.dir("classes") }
val componentAotWasmDir = aotDir.map { it.dir("wasm") }

dependencies {
    implementation("io.roastedroot:typewire-runtime:0.0.1")
    implementation("io.roastedroot:typewire-parser:0.0.1")
    implementation("io.roastedroot:typewire-wasi-p2:0.0.1")
    annotationProcessor("io.roastedroot:typewire-bindgen-processor:0.0.1")

    implementation("com.google.protobuf:protobuf-java:4.32.1")

    // The JDK's built-in websocket stalls delivering server-pushed frames on
    // this backend (handshake replies flow; anything the delivery edge pushes
    // later never surfaces — verified with the JDK's own transport debug, on
    // JDK 21 and 25, with and without client keepalive pings, while the ws
    // package on Node receives the same pushes fine). This small dependency
    // replaces the JDK transport.
    implementation("org.java-websocket:Java-WebSocket:1.6.0")

    endiveCompilerCli("run.endive:build-time-compiler-cli-experimental:1.3.0")

    testImplementation("org.junit.jupiter:junit-jupiter:5.12.2")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher")
}

// The @Bindgen processor reads the WIT world from a wit/ resource on the
// compile class path; the crate's wit/ tree (rc-x509.wit plus the vendored
// WASI deps) is mirrored there before compilation so the guest and the host
// bindings generate from one source of truth.
val bindgenWit = layout.buildDirectory.dir("bindgen-wit")
val copyWitForBindgen by tasks.registering(Copy::class) {
    from(rootDir.resolve("../../../../../lib/rc-x509-wasm/wit"))
    into(bindgenWit.map { it.dir("wit") })
}

// Extract the guest reactor's core module from the component binary: a
// component's core-module section (id 1) carries the machine code the
// canonical-ABI adapters lower into, and the Endive AOT compiler parses core
// modules only. The wasip2 target also embeds small adapter modules; the
// script picks the largest section, which is the reactor.
val extractCoreModule by tasks.registering(Exec::class) {
    group = "build"
    commandLine(
        "node",
        rootDir.resolve("extract-component-core.mjs").toString(),
        componentWasm.get().toString(),
        componentCoreWasm.get().toString(),
    )
    inputs.file(componentWasm)
    outputs.file(componentCoreWasm)
}

// Ahead-of-time compile the reactor with the Endive build-time compiler: every
// wasm function body becomes JVM bytecode, the stripped module structure is
// kept in an RcX509Component.meta wasm resource, and a CompiledModule wrapper
// source is generated for the main source set. Method splitting keeps
// oversized functions AOT-compiled instead of falling back to the interpreter,
// and the interpreter fallback is a hard error so a silent demotion cannot
// ship (see the libdatadog remote-config component POC's AOT pipeline, which
// this mirrors).
val componentAotCompile by tasks.registering(JavaExec::class) {
    group = "build"
    classpath = endiveCompilerCli
    mainClass.set("run.endive.experimental.compiler.cli.Cli")
    argumentProviders.add(CommandLineArgumentProvider {
        listOf(
            componentCoreWasm.get().toString(),
            "--prefix", "com.datadoghq.rcx509.wit.RcX509Component",
            "--source-dir", componentAotSources.get().toString(),
            "--class-dir", componentAotClasses.get().toString(),
            "--wasm-dir", componentAotWasmDir.get().toString(),
            "--interpreter-fallback", "FAIL",
            "--method-splitting",
        )
    })
    inputs.file(componentCoreWasm)
    outputs.dirs(componentAotSources, componentAotClasses, componentAotWasmDir)
    dependsOn(extractCoreModule)
}

sourceSets {
    main {
        // The generated RcX509Component wrapper compiles with the main
        // sources; the machine classes and the stripped .meta wasm load from
        // the classpath.
        java.srcDir(componentAotSources)
        resources.srcDir(componentAotClasses)
        resources.srcDir(componentAotWasmDir)
    }
}

tasks.named<JavaCompile>("compileJava") {
    dependsOn(componentAotCompile, copyWitForBindgen)
    // The generated wrapper references the machine class constructor.
    classpath += files(componentAotClasses)
    // The WIT resource for the @Bindgen processor.
    classpath += files(bindgenWit)
}

tasks.named("processResources") {
    dependsOn(componentAotCompile)
}

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

application {
    mainClass.set("com.datadoghq.rcx509.wit.E2E")
}

tasks.named<Test>("test") {
    useJUnitPlatform()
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

java {
    toolchain {
        languageVersion.set(JavaLanguageVersion.of(21))
    }
}

application {
    mainClass.set("com.datadoghq.rcx509.wit.E2E")
}

tasks.named<Test>("test") {
    useJUnitPlatform()
}

