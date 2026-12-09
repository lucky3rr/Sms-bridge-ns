package com.example.auth

import android.content.Context
import com.example.data.DeviceConfigStore
import com.example.data.DeviceSession
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseAuthException
import com.google.firebase.auth.FirebaseAuthUserCollisionException
import com.google.firebase.auth.auth
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.tasks.await

class DeviceAuthManager(
  private val configStore: DeviceConfigStore,
  private val auth: FirebaseAuth = Firebase.auth,
) {
  constructor(context: Context) : this(
    configStore = DeviceConfigStore(context.applicationContext),
    auth = Firebase.auth,
  )

  suspend fun ensureSignedIn(allowSwitchFromAdmin: Boolean = false): Result<DeviceSession> {
    return try {
      authMutex.withLock {
        if (!allowSwitchFromAdmin && configStore.isAdminSessionActive()) {
          return@withLock Result.failure(
            IllegalStateException("この端末では管理者モードが有効です。")
          )
        }

        val creds = configStore.getOrCreateCredentials()
        val current = auth.currentUser
        if (current != null && current.email.equals(creds.email, ignoreCase = true)) {
          if (!creds.accountCreated) {
            configStore.markAccountCreated(true)
          }
          return@withLock Result.success(
            DeviceSession(
              uid = current.uid,
              deviceId = creds.deviceId,
              deviceName = configStore.getDeviceName(),
            )
          )
        }

        if (current != null) {
          auth.signOut()
        }

        val user = if (!creds.accountCreated) {
          try {
            auth.createUserWithEmailAndPassword(creds.email, creds.password).await().user
          } catch (collision: FirebaseAuthUserCollisionException) {
            auth.signInWithEmailAndPassword(creds.email, creds.password).await().user
          } catch (authEx: FirebaseAuthException) {
            if (authEx.errorCode == "ERROR_EMAIL_ALREADY_IN_USE") {
              auth.signInWithEmailAndPassword(creds.email, creds.password).await().user
            } else {
              throw authEx
            }
          }
        } else {
          try {
            auth.signInWithEmailAndPassword(creds.email, creds.password).await().user
          } catch (authEx: FirebaseAuthException) {
            if (authEx.errorCode == "ERROR_USER_NOT_FOUND") {
              auth.createUserWithEmailAndPassword(creds.email, creds.password).await().user
            } else {
              throw authEx
            }
          }
        } ?: return@withLock Result.failure(
          IllegalStateException("端末セッションを認証できませんでした。")
        )

        configStore.markAccountCreated(true)
        Result.success(
          DeviceSession(
            uid = user.uid,
            deviceId = creds.deviceId,
            deviceName = configStore.getDeviceName(),
          )
        )
      }
    } catch (e: CancellationException) {
      throw e
    } catch (e: FirebaseAuthException) {
      Result.failure(IllegalStateException(mapAuthError(e)))
    } catch (e: Exception) {
      Result.failure(
        IllegalStateException(e.localizedMessage ?: "端末の認証に失敗しました。")
      )
    }
  }

  private fun mapAuthError(e: FirebaseAuthException): String {
    return when (e.errorCode) {
      "ERROR_OPERATION_NOT_ALLOWED" ->
        "Firebase コンソールでメール/パスワード認証が有効になっていません。"
      "ERROR_NETWORK_REQUEST_FAILED" ->
        "端末接続中にネットワークエラーが発生しました。インターネット接続を確認してください。"
      else -> e.localizedMessage ?: "端末認証エラー (${e.errorCode})"
    }
  }

  private companion object {
    val authMutex = Mutex()
  }
}
