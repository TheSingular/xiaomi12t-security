buildscript {
    repositories {
        google()
        mavenCentral()
    }
    dependencies {
        // AGP 9 needs the Kotlin Gradle plugin even for Java-only projects. This is the
        // version already in the local Gradle cache, so offline builds work.
        classpath("org.jetbrains.kotlin:kotlin-gradle-plugin:2.4.10")
    }
}

plugins {
    id("com.android.application") version "9.4.0" apply false
}
