plugins {
    id("com.android.application")
}

android {
    namespace = "io.github.thesingular.secbackports"
    compileSdk = 36

    defaultConfig {
        applicationId = "io.github.thesingular.secbackports"
        minSdk = 33
        targetSdk = 36
        versionCode = 2
        versionName = "1.0.1"
    }

    buildTypes {
        release {
            // The module is a few small classes that are only reached through reflection by
            // the Xposed framework, so there is nothing for a shrinker to gain.
            isMinifyEnabled = false
            signingConfig = signingConfigs.getByName("debug")
        }
    }

    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }

    lint {
        checkReleaseBuilds = false
    }
}

dependencies {
    compileOnly("io.github.libxposed:api:102.0.0")
}
