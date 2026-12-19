plugins {
    kotlin("jvm") version "2.0.0"
}

repositories {
    mavenCentral()
}

dependencies {
    testImplementation(kotlin("test"))
}

sourceSets {
    main {
        kotlin.srcDir("kotlin/src/main/kotlin")
    }
    test {
        kotlin.srcDir("kotlin/src/test/kotlin")
    }
}
