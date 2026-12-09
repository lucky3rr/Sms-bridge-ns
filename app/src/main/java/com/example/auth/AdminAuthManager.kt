package com.example.auth

import com.example.data.AdminSession
import com.example.data.DeviceConfigStore
import com.example.data.OperationType
import com.example.data.handleFirestoreError
import com.google.firebase.Firebase
import com.google.firebase.auth.FirebaseAuth
import com.google.firebase.auth.FirebaseAuthException
import com.google.firebase.auth.FirebaseAuthUserCollisionException
import com.google.firebase.auth.auth
import com.google.firebase.firestore.FieldValue
import com.google.firebase.firestore.FirebaseFirestore
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.tasks.await
import kotlinx.coroutines.withContext

class AdminAuthManager(
  private val db: FirebaseFirestore,
  private val configStore: DeviceConfigStore,
  private val auth: FirebaseAuth = Firebase.auth,
) {
  fun normalizeUsername(raw: String): String =
    raw.trim().removePrefix("@").lowercase()

  fun isValidUsername(normalized: String): Boolean =
    normalized.length in 3..30 && normalized.matches(USERNAME_REGEX)

  fun restoreAdminSessionIfActive(): AdminSession? {
    if (!configStore.isAdminSessionActive()) return null
    val current = auth.currentUser ?: run {
      configStore.setAdminSessionActive(false, null)
      return null
    }
    val email = current.email.orEmpty()
    if (email.startsWith("dev_") && email.endsWith("@smsbridge.app")) {
      configStore.setAdminSessionActive(false, null)
      return null
    }
    val username = configStore.getAdminUsername()
      ?: email.substringBefore("@").ifBlank { "Admin" }
    return AdminSession(
      uid = current.uid,
      username = username,
      email = email,
    )
  }

  suspend fun signInAdmin(
    identifierRaw: String,
    password: String,
  ): Result<AdminSession> {
    val trimmedIdentifier = identifierRaw.trim()
    if (trimmedIdentifier.isBlank()) {
      return Result.failure(IllegalArgumentException("管理者のユーザー名またはメールを入力してください。"))
    }
    if (password.length < 6) {
      return Result.failure(IllegalArgumentException("パスワードは6文字以上で入力してください。"))
    }

    return try {
      val isDirectEmail = trimmedIdentifier.contains("@") && !trimmedIdentifier.startsWith("@")
      val normalizedUsername = if (isDirectEmail) {
        trimmedIdentifier.substringBefore("@").lowercase().take(30).ifBlank { "admin" }
      } else {
        normalizeUsername(trimmedIdentifier)
      }

      if (!isDirectEmail && !isValidUsername(normalizedUsername)) {
        return Result.failure(
          IllegalArgumentException(
            "ユーザー名は3〜30文字（英数字、_、.、-）で入力してください。"
          )
        )
      }

      val resolvedEmail = if (isDirectEmail) {
        trimmedIdentifier
      } else {
        val lookupPath = "usernames/$normalizedUsername"
        val lookupSnap = try {
          db.collection("usernames").document(normalizedUsername).get().await()
        } catch (e: CancellationException) {
          throw e
        } catch (e: Exception) {
          handleFirestoreError(e, OperationType.GET, lookupPath)
          null
        }
        lookupSnap?.getString("email")?.trim()?.takeIf { it.isNotBlank() }
          ?: "${normalizedUsername}@smsbridge.app"
      }

      val authResult = auth.signInWithEmailAndPassword(resolvedEmail, password).await()
      val user = authResult.user ?: return Result.failure(
        IllegalStateException("管理者としてログインできませんでした。")
      )

      val (isPrimary, activeAdminUidInConfig) = claimOrVerifyAdminConfig(
        uid = user.uid,
        adminUsername = normalizedUsername,
      )

      configStore.setAdminSessionActive(true, normalizedUsername)
      Result.success(
        AdminSession(
          uid = user.uid,
          username = normalizedUsername,
          email = resolvedEmail,
          isPrimaryAdmin = isPrimary,
          activeAdminUidInConfig = activeAdminUidInConfig,
        )
      )
    } catch (e: CancellationException) {
      throw e
    } catch (e: FirebaseAuthException) {
      Result.failure(IllegalStateException(mapAdminAuthError(e, isSignUp = false)))
    } catch (e: Exception) {
      Result.failure(IllegalStateException(e.localizedMessage ?: "管理者ログインに失敗しました。"))
    }
  }

  suspend fun createAdminAccount(
    usernameRaw: String,
    password: String,
  ): Result<AdminSession> {
    val username = normalizeUsername(usernameRaw)
    if (!isValidUsername(username)) {
      return Result.failure(
        IllegalArgumentException(
          "ユーザー名は3〜30文字（英数字、_、.、-）で入力してください。"
        )
      )
    }
    if (password.length < 6) {
      return Result.failure(IllegalArgumentException("パスワードは6文字以上で入力してください。"))
    }

    return try {
      val existingLookup = db.collection("usernames").document(username).get().await()
      if (existingLookup.exists()) {
        return Result.failure(
          IllegalStateException("ユーザー名 @$username は既に使用されています。ログインしてください。")
        )
      }

      val email = "${username}@smsbridge.app"
      val authResult = auth.createUserWithEmailAndPassword(email, password).await()
      val user = authResult.user ?: return Result.failure(
        IllegalStateException("管理者アカウントの作成に失敗しました。")
      )

      val uid = user.uid
      runCatching {
        db.collection("users").document(uid).set(
          mapOf(
            "userId" to uid,
            "username" to username,
            "email" to email,
            "adminUid" to uid,
            "createdAt" to FieldValue.serverTimestamp(),
            "updatedAt" to FieldValue.serverTimestamp(),
          )
        ).await()
      }
      runCatching {
        db.collection("usernames").document(username).set(
          mapOf(
            "uid" to uid,
            "username" to username,
            "email" to email,
            "createdAt" to FieldValue.serverTimestamp(),
            "updatedAt" to FieldValue.serverTimestamp(),
          )
        ).await()
      }

      val (isPrimary, activeAdminUidInConfig) = claimOrVerifyAdminConfig(
        uid = uid,
        adminUsername = username,
      )
      configStore.setAdminSessionActive(true, username)

      Result.success(
        AdminSession(
          uid = uid,
          username = username,
          email = email,
          isPrimaryAdmin = isPrimary,
          activeAdminUidInConfig = activeAdminUidInConfig,
        )
      )
    } catch (e: CancellationException) {
      throw e
    } catch (_: FirebaseAuthUserCollisionException) {
      Result.failure(
        IllegalStateException("ユーザー名 @$username は既に登録されています。ログインしてください。")
      )
    } catch (e: FirebaseAuthException) {
      Result.failure(IllegalStateException(mapAdminAuthError(e, isSignUp = true)))
    } catch (e: Exception) {
      Result.failure(IllegalStateException(e.localizedMessage ?: "管理者アカウントの作成に失敗しました。"))
    }
  }

  suspend fun refreshAdminConfigStatus(session: AdminSession): AdminSession {
    return try {
      val (isPrimary, activeUid) = claimOrVerifyAdminConfig(
        uid = session.uid,
        adminUsername = session.username,
      )
      session.copy(
        isPrimaryAdmin = isPrimary,
        activeAdminUidInConfig = activeUid,
      )
    } catch (e: CancellationException) {
      throw e
    } catch (_: Exception) {
      session
    }
  }

  private suspend fun claimOrVerifyAdminConfig(
    uid: String,
    adminUsername: String,
  ): Pair<Boolean, String?> {
    val configPath = "app_config/admin"
    val ref = db.collection("app_config").document("admin")
    val safeName = adminUsername.trim().ifBlank { "admin" }.take(64)
    return try {
      val snap = ref.get().await()
      if (!snap.exists()) {
        ref.set(
          mapOf(
            "adminUid" to uid,
            "adminUsername" to safeName,
            "createdAt" to FieldValue.serverTimestamp(),
            "updatedAt" to FieldValue.serverTimestamp(),
          )
        ).await()
        configStore.saveAdminUid(uid)
        true to uid
      } else {
        val currentAdminUid = snap.getString("adminUid")?.trim()?.takeIf { it.isNotBlank() }
        if (currentAdminUid == uid) {
          ref.update(
            mapOf(
              "adminUsername" to safeName,
              "updatedAt" to FieldValue.serverTimestamp(),
            )
          ).await()
          configStore.saveAdminUid(uid)
          true to uid
        } else {
          false to currentAdminUid
        }
      }
    } catch (e: CancellationException) {
      throw e
    } catch (e: Exception) {
      handleFirestoreError(e, OperationType.WRITE, configPath)
      false to null
    }
  }

  suspend fun signOutAdmin() {
    withContext(NonCancellable) {
      configStore.setAdminSessionActive(false, null)
      auth.signOut()
    }
  }

  private fun mapAdminAuthError(
    e: FirebaseAuthException,
    isSignUp: Boolean,
  ): String {
    return when (e.errorCode) {
      "ERROR_INVALID_CREDENTIAL",
      "ERROR_WRONG_PASSWORD",
      "ERROR_USER_NOT_FOUND",
      -> if (isSignUp) {
        "この認証情報では管理者アカウントを作成できません。"
      } else {
        "ユーザー名またはパスワードが正しくないか、アカウントが未作成です。初めての場合は「管理者を作成」をお試しください。"
      }
      "ERROR_EMAIL_ALREADY_IN_USE" ->
        "このユーザー名は既に登録されています。ログインに切り替えてください。"
      "ERROR_WEAK_PASSWORD" ->
        "パスワードが弱すぎます。6文字以上で入力してください。"
      "ERROR_NETWORK_REQUEST_FAILED" ->
        "ネットワークエラーです。インターネット接続を確認して再試行してください。"
      else -> e.localizedMessage ?: "管理者認証エラー (${e.errorCode})"
    }
  }

  private companion object {
    val USERNAME_REGEX = Regex("^[a-z0-9_\\.\\-]+$")
  }
}
