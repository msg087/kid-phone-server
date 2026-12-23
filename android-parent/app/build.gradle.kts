plugins {
    id("com.android.application") version "8.13.0"
    id("org.jetbrains.kotlin.android") version "2.1.20"
}

android {
    namespace = "com.kidsmdm.parent"
    compileSdk = 36
    defaultConfig {
        applicationId = "com.kidsmdm.parent"
        minSdk = 30
        targetSdk = 36
        versionCode = 12
        versionName = "0.1.11"
        val host = providers.gradleProperty("parentHost").getOrElse("kids-mdm.gannettsolutions.io")
        require(host.matches(Regex("[a-z0-9]+(?:[.-][a-z0-9]+)*"))) { "parentHost must be a DNS hostname" }
        buildConfigField("String", "PARENT_HOST", "\"$host\"")
    }
    buildTypes { debug { applicationIdSuffix = ".debug" } }
    buildFeatures { buildConfig = true }
    compileOptions {
        sourceCompatibility = JavaVersion.VERSION_17
        targetCompatibility = JavaVersion.VERSION_17
    }
    kotlinOptions { jvmTarget = "17" }
}

dependencies { implementation("com.squareup.okhttp3:okhttp:4.12.0") }
