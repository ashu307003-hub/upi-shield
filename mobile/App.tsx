import { CameraView, useCameraPermissions } from "expo-camera";
import * as ImagePicker from "expo-image-picker";
import { StatusBar } from "expo-status-bar";
import { useShareIntent } from "expo-share-intent";
import { useEffect, useMemo, useState } from "react";
import {
  ActivityIndicator,
  Image,
  Linking,
  Pressable,
  ScrollView,
  StyleSheet,
  Text,
  TextInput,
  View,
} from "react-native";
import {
  AdminOverview,
  AdminWorkItem,
  AdminUser,
  AdminEvent,
  Analyst,
  checkLink,
  checkPaymentScreenshot,
  checkQr,
  completeMfa,
  captureWebsite,
  Dashboard,
  getAdminData,
  getAnalyst,
  getDashboard,
  getScamNews,
  login,
  LoginResult,
  logout,
  MfaCompletionResult,
  PaymentScreenshotReview,
  readSessionToken,
  register,
  RiskResult,
  ScamNewsItem,
  resetPassword,
  requestPasswordReset,
  sessionRestoreErrorMessage,
  WebsiteDetection,
} from "./src/api";
import { resolveMobileEndpoints } from "./src/config";

const mobileEndpoints = resolveMobileEndpoints(
  process.env.EXPO_PUBLIC_API_URL,
  process.env.EXPO_PUBLIC_WEB_URL,
);

type Screen =
  | "dashboard"
  | "news"
  | "check"
  | "payment"
  | "scan"
  | "guide"
  | "profile"
  | "admin"
  | "settings";

function extractSharedLink(value: string | null | undefined): string {
  if (!value) return "";
  const trimmed = value.trim();
  try {
    const parsed = new URL(trimmed);
    if (["http:", "https:", "upi:"].includes(parsed.protocol)) return parsed.href;
  } catch {
    const match = trimmed.match(/(?:https?:\/\/|upi:\/\/)[^\s<>"']+/i);
    if (match) return match[0].replace(/[),.!?]+$/, "");
  }
  return "";
}

export default function App() {
  const { hasShareIntent, shareIntent, resetShareIntent } = useShareIntent();
  const [cameraPermission, requestCameraPermission] = useCameraPermissions();
  const { apiUrl, configurationError } = mobileEndpoints;
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<Analyst | null>(null);
  const [screen, setScreen] = useState<Screen>("dashboard");
  const [email, setEmail] = useState("");
  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [mfaChallenge, setMfaChallenge] = useState<
    Extract<LoginResult, { kind: "mfa" }> | null
  >(null);
  const [mfaCode, setMfaCode] = useState("");
  const [isRequestingReset, setIsRequestingReset] = useState(false);
  const [resetRequestSent, setResetRequestSent] = useState(false);
  const [resetCompleted, setResetCompleted] = useState(false);
  const [resetToken, setResetToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmNewPassword, setConfirmNewPassword] = useState("");
  const [isRegistering, setIsRegistering] = useState(false);
  const [fullName, setFullName] = useState("");
  const [mobileNumber, setMobileNumber] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [target, setTarget] = useState("");
  const [brandKeywords, setBrandKeywords] = useState("");
  const [result, setResult] = useState<RiskResult | null>(null);
  const [websiteDetection, setWebsiteDetection] =
    useState<WebsiteDetection | null>(null);
  const [paymentImage, setPaymentImage] =
    useState<ImagePicker.ImagePickerAsset | null>(null);
  const [paymentReview, setPaymentReview] =
    useState<PaymentScreenshotReview | null>(null);
  const [paymentBusy, setPaymentBusy] = useState(false);
  const [dashboard, setDashboard] = useState<Dashboard | null>(null);
  const [scamNews, setScamNews] = useState<ScamNewsItem[]>([]);
  const [newsCheckedAt, setNewsCheckedAt] = useState<string | null>(null);
  const [newsFailedSources, setNewsFailedSources] = useState<string[]>([]);
  const [newsLoading, setNewsLoading] = useState(false);
  const [newsError, setNewsError] = useState("");
  const [newsRefreshVersion, setNewsRefreshVersion] = useState(0);
  const [showPublicNews, setShowPublicNews] = useState(false);
  const [adminData, setAdminData] = useState<{
    overview: AdminOverview;
    users: AdminUser[];
    events: AdminEvent[];
    work_items: AdminWorkItem[];
    work_items_as_of: string;
  } | null>(null);
  const [screenLoading, setScreenLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [scanned, setScanned] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
  const [ready, setReady] = useState(false);

  useEffect(() => {
    let active = true;
    async function restore() {
      if (configurationError) {
        if (active) setReady(true);
        return;
      }
      try {
        const savedToken = await readSessionToken();
        if (!active) return;
        if (savedToken) {
          const analyst = await getAnalyst(apiUrl, savedToken);
          if (active) {
            setToken(savedToken);
            setUser(analyst);
          }
        }
      } catch (restoreError) {
        if (active) setError(sessionRestoreErrorMessage(restoreError));
      } finally {
        if (active) setReady(true);
      }
    }
    void restore();
    return () => {
      active = false;
    };
  }, [apiUrl, configurationError]);

  useEffect(() => {
    if (!hasShareIntent) return;
    const shared = extractSharedLink(shareIntent.webUrl ?? shareIntent.text);
    if (shared) {
      setTarget(shared);
      setResult(null);
      setScreen("check");
      setNotice("Shared link received. Tap Check link to review it.");
    } else if (shareIntent.files?.length) {
      setNotice(
        "Image sharing from other apps is not supported yet. Open Payment to choose a screenshot.",
      );
    }
    resetShareIntent();
  }, [hasShareIntent, resetShareIntent, shareIntent]);

  useEffect(() => {
    if (!user || !token || !apiUrl) return;
    let active = true;
    getDashboard(apiUrl, token)
      .then((data) => {
        if (active) setDashboard(data);
      })
      .catch((dashboardError: unknown) => {
        if (active) {
          setError(
            dashboardError instanceof Error
              ? dashboardError.message
              : "Could not load the dashboard.",
          );
        }
      });
    return () => {
      active = false;
    };
  }, [apiUrl, token, user]);

  useEffect(() => {
    if (!token || !apiUrl) return;
    const activeApiUrl = apiUrl;
    const activeToken = token;
    let active = true;

    async function loadScreenData() {
      try {
        setScreenLoading(true);
        setError("");
        const data = await getAdminData(activeApiUrl, activeToken);
        if (active) setAdminData(data);
      } catch (loadError: unknown) {
        if (active) {
          setError(
            loadError instanceof Error
              ? loadError.message
              : "Could not load this page.",
          );
        }
      } finally {
        if (active) setScreenLoading(false);
      }
    }

    if (screen === "admin" && user?.is_admin) {
      void loadScreenData();
    }
    return () => {
      active = false;
    };
  }, [apiUrl, screen, token, user?.is_admin]);

  useEffect(() => {
    if (
      !apiUrl ||
      (screen !== "news" && !(showPublicNews && !user))
    ) {
      return;
    }
    let active = true;
    setNewsLoading(true);
    setNewsError("");
    getScamNews(apiUrl)
      .then((feed) => {
        if (!active) return;
        setScamNews(feed.items);
        setNewsCheckedAt(feed.last_checked_at);
        setNewsFailedSources(feed.failed_sources);
      })
      .catch((loadError: unknown) => {
        if (active) {
          setNewsError(
            loadError instanceof Error
              ? loadError.message
              : "Could not load scam-news updates.",
          );
        }
      })
      .finally(() => {
        if (active) setNewsLoading(false);
      });
    return () => {
      active = false;
    };
  }, [apiUrl, newsRefreshVersion, screen, showPublicNews, user]);

  const title = useMemo(() => {
    if (screen === "check") return "Check a website";
    if (screen === "payment") return "Payment screenshot";
    if (screen === "scan") return "Scan a QR code";
    if (screen === "news") return "UPI safety updates";
    if (screen === "guide") return "Getting started";
    if (screen === "profile") return "My profile";
    if (screen === "admin") return "Admin tools";
    if (screen === "settings") return "Settings";
    return "Website checks";
  }, [screen]);

  async function handleLogin() {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const result = await login(apiUrl, identifier, password);
      setPassword("");
      if (result.kind === "mfa") {
        setMfaChallenge(result);
        setMfaCode("");
        return;
      }
      setToken(result.sessionToken);
      setUser(result.user);
      setScreen("dashboard");
    } catch (loginError: unknown) {
      setError(
        loginError instanceof Error
          ? loginError.message
          : "Could not sign in.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleMfaCompletion(result: MfaCompletionResult) {
    setMfaChallenge(null);
    setToken(result.sessionToken);
    setUser(result.user);
    setMfaCode("");
    setScreen("dashboard");
  }

  async function handleMfaVerify() {
    if (!mfaChallenge || !mfaCode.trim()) return;
    setError("");
    setNotice("");
    setBusy(true);
    try {
      await handleMfaCompletion(
        await completeMfa(apiUrl, mfaChallenge.challengeToken, mfaCode.trim()),
      );
    } catch (mfaError: unknown) {
      setError(
        mfaError instanceof Error
          ? mfaError.message
          : "Could not verify your multi-factor code.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateAccount() {
    setError("");
    setNotice("");
    if (!fullName.trim() || !mobileNumber.trim()) {
      setError("Enter your name and mobile number.");
      return;
    }
    if (password.length < 12 || password.length > 128) {
      setError("Use a password with 12 to 128 characters.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Your passwords do not match.");
      return;
    }

    setBusy(true);
    try {
      const response = await register(apiUrl, {
        fullName: fullName.trim(),
        mobileNumber,
        email,
        password,
      });
      setIsRegistering(false);
      setPassword("");
      setConfirmPassword("");
      setNotice(response.message);
    } catch (registrationError: unknown) {
      setError(
        registrationError instanceof Error
          ? registrationError.message
          : "Could not create your account.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function handlePasswordResetRequest() {
    setError("");
    setNotice("");
    setBusy(true);
    try {
      const message = await requestPasswordReset(apiUrl, identifier);
      setResetRequestSent(true);
      setNotice(message);
    } catch (resetError: unknown) {
      setError(
        resetError instanceof Error
          ? resetError.message
          : "Could not request a password reset.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function handlePasswordReset() {
    setError("");
    setNotice("");
    if (newPassword.length < 12 || newPassword.length > 128) {
      setError("Use a new password with 12 to 128 characters.");
      return;
    }
    if (newPassword !== confirmNewPassword) {
      setError("Your new passwords do not match.");
      return;
    }

    setBusy(true);
    try {
      const message = await resetPassword(apiUrl, resetToken, newPassword);
      setResetCompleted(true);
      setPassword("");
      setNewPassword("");
      setConfirmNewPassword("");
      setNotice(`${message} You can now sign in on this screen.`);
    } catch (resetError: unknown) {
      setError(
        resetError instanceof Error
          ? resetError.message
          : "Could not update your password.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleCheckLink(value = target) {
    if (!token || !apiUrl) return;
    setError("");
    setNotice("");
    setBusy(true);
    setResult(null);
    try {
      setResult(await checkLink(apiUrl, token, value));
    } catch (checkError: unknown) {
      setError(
        checkError instanceof Error
          ? checkError.message
          : "Could not check this link.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleWebsiteCapture() {
    if (!token || !apiUrl) return;
    setError("");
    setNotice("");
    setBusy(true);
    setWebsiteDetection(null);
    try {
      const detection = await captureWebsite(
        apiUrl,
        token,
        target,
        brandKeywords
          .split(",")
          .map((keyword) => keyword.trim())
          .filter(Boolean),
      );
      setWebsiteDetection(detection);
      setNotice("Website check saved to your dashboard.");
      try {
        setDashboard(await getDashboard(apiUrl, token));
      } catch {
        setError("Website check saved, but the dashboard could not be refreshed.");
      }
    } catch (captureError: unknown) {
      setError(
        captureError instanceof Error
          ? captureError.message
          : "Could not check this website.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleChoosePaymentScreenshot() {
    setError("");
    try {
      const selection = await ImagePicker.launchImageLibraryAsync({
        mediaTypes: ["images"],
        allowsEditing: false,
        quality: 1,
      });
      if (selection.canceled) return;

      const selectedImage = selection.assets[0];
      if (!selectedImage) {
        setError("No payment screenshot was selected.");
        return;
      }

      setPaymentImage(selectedImage);
      setPaymentReview(null);
      setNotice("");
    } catch (pickerError: unknown) {
      setError(
        pickerError instanceof Error
          ? pickerError.message
          : "Could not open your photo library.",
      );
    }
  }

  async function handlePaymentScreenshotReview() {
    if (!token || !apiUrl || !paymentImage) {
      setError("Choose a payment screenshot first.");
      return;
    }

    setError("");
    setNotice("");
    setPaymentReview(null);
    setPaymentBusy(true);
    try {
      setPaymentReview(
        await checkPaymentScreenshot(apiUrl, token, {
          uri: paymentImage.uri,
          fileName: paymentImage.fileName,
          mimeType: paymentImage.mimeType,
        }),
      );
    } catch (reviewError: unknown) {
      setError(
        reviewError instanceof Error
          ? reviewError.message
          : "Could not review this payment screenshot.",
      );
    } finally {
      setPaymentBusy(false);
    }
  }

  async function handleQrScan(data: string) {
    if (!token || !apiUrl || scanned) return;
    setScanned(true);
    setError("");
    setNotice("");
    setBusy(true);
    setResult(null);
    try {
      setResult(await checkQr(apiUrl, token, data));
    } catch (checkError: unknown) {
      setError(
        checkError instanceof Error
          ? checkError.message
          : "Could not check this QR code.",
      );
    } finally {
      setBusy(false);
    }
  }

  async function handleLogout() {
    setError("");
    if (apiUrl && token) {
      try {
        await logout(apiUrl, token);
      } catch (logoutError: unknown) {
        setError(
          logoutError instanceof Error
            ? logoutError.message
            : "Could not sign out. Try again.",
        );
        return;
      }
    }
    setToken(null);
    setUser(null);
    setDashboard(null);
    setPaymentImage(null);
    setPaymentReview(null);
    setPassword("");
    setMfaChallenge(null);
    setMfaCode("");
    setScreen("dashboard");
  }

  function onBarcodeScanned({ data }: { data: string }) {
    void handleQrScan(data);
  }

  async function handleOpenGuide() {
    try {
      await Linking.openURL(`${mobileEndpoints.webUrl}/getting-started`);
    } catch (linkError: unknown) {
      setError(
        linkError instanceof Error
          ? linkError.message
          : "Could not open the UPI Shield getting-started guide.",
      );
    }
  }

  if (configurationError) {
    return (
      <View style={styles.centered}>
        <StatusBar style="light" />
        <Text style={styles.loginCardTitle}>Configuration required</Text>
        <Text style={styles.bodyText}>{configurationError}</Text>
      </View>
    );
  }

  if (!ready) {
    return (
      <View style={styles.centered}>
        <ActivityIndicator color={colors.mint} size="large" />
        <Text style={styles.muted}>Opening UPI Shield…</Text>
      </View>
    );
  }

  if (!user || !token) {
    return (
      <ScrollView
        contentContainerStyle={styles.loginPage}
        keyboardShouldPersistTaps="handled"
      >
        <StatusBar style="light" />
        <View style={styles.loginHero}>
          <View style={styles.loginBrandRow}>
            <View style={styles.brandMark}>
              <Text style={styles.brandLetter}>U</Text>
            </View>
            <Text style={styles.brandTitle}>UPI Shield</Text>
          </View>
          <Text style={styles.loginEyebrow}>A SAFER WAY TO CHECK WEBSITES</Text>
          <Text style={styles.loginHeadline}>Check before you trust.</Text>
          <Text style={styles.loginSubtitle}>
            Check websites for warning signs, and review payment links and QR
            codes before you continue.
          </Text>
          <Pressable
            accessibilityRole="link"
            onPress={() => void handleOpenGuide()}
            style={styles.loginGuideLink}
          >
            <Text style={styles.loginGuideLinkText}>
              New to UPI Shield? Learn what the features do
            </Text>
          </Pressable>
        </View>

        <View style={styles.loginFormCard}>
          <Text style={styles.loginCardKicker}>
            {mfaChallenge
              ? "EMAIL CODE SIGN-IN"
              : isRegistering
                ? "CREATE YOUR ACCOUNT"
                : "SECURE ACCOUNT"}
          </Text>
          <Text style={styles.loginCardTitle}>
            {mfaChallenge
              ? "Verify your sign-in"
              : isRegistering
                ? "Create your account"
                : isRequestingReset
                  ? "Reset your password"
                  : "Sign in"}
          </Text>
          {mfaChallenge ? (
            <View style={styles.mfaPanel}>
              <Text style={styles.bodyText}>
                Enter the 6-digit code sent to the email address on your
                account. Check your spam folder if needed. The code expires in
                five minutes; go back and sign in again to request another.
              </Text>
              <Text style={styles.label}>Email verification code</Text>
              <TextInput
                autoCapitalize="none"
                autoComplete="one-time-code"
                autoCorrect={false}
                keyboardType="number-pad"
                onChangeText={setMfaCode}
                maxLength={6}
                placeholder="Enter 6-digit code"
                placeholderTextColor={colors.placeholder}
                style={styles.input}
                value={mfaCode}
              />
              {error ? <Message tone="error" text={error} /> : null}
              <PrimaryButton
                disabled={busy || !mfaCode.trim()}
                label={busy ? "Verifying…" : "Verify and continue"}
                onPress={() => void handleMfaVerify()}
              />
              <Pressable
                disabled={busy}
                onPress={() => {
                  setMfaChallenge(null);
                  setMfaCode("");
                  setPassword("");
                  setError("");
                }}
              >
                <Text style={styles.linkText}>Back to sign in</Text>
              </Pressable>
            </View>
          ) : (
            <>
              {isRegistering ? (
                <>
                  <Text style={styles.label}>Full name</Text>
                  <TextInput
                    autoComplete="name"
                    onChangeText={setFullName}
                    placeholder="Your name"
                    placeholderTextColor={colors.placeholder}
                    style={styles.input}
                    value={fullName}
                  />
                  <Text style={styles.label}>Mobile number</Text>
                  <TextInput
                    autoComplete="tel"
                    keyboardType="phone-pad"
                    onChangeText={setMobileNumber}
                    placeholder="+91 98765 43210"
                    placeholderTextColor={colors.placeholder}
                    style={styles.input}
                    value={mobileNumber}
                  />
                </>
              ) : null}
              <Text style={styles.label}>
                {isRegistering ? "Email address" : "Email or mobile number"}
              </Text>
              <TextInput
                autoCapitalize="none"
                autoComplete={isRegistering ? "email" : "username"}
                keyboardType={isRegistering ? "email-address" : "default"}
                onChangeText={isRegistering ? setEmail : setIdentifier}
                placeholder={
                  isRegistering
                    ? "you@organization.com"
                    : "Email address or +91 mobile number"
                }
                placeholderTextColor={colors.placeholder}
                style={styles.input}
                value={isRegistering ? email : identifier}
              />
              {isRequestingReset ? (
                <>
                  <Text style={styles.bodyText}>
                    Enter the email or mobile number registered to your
                    account. We’ll send reset instructions to its email
                    address.
                  </Text>
                  {notice ? <Message tone="info" text={notice} /> : null}
                  {error ? <Message tone="error" text={error} /> : null}
                  {!resetRequestSent ? (
                    <PrimaryButton
                      disabled={busy}
                      label={busy ? "Sending…" : "Send reset link"}
                      onPress={() => void handlePasswordResetRequest()}
                    />
                  ) : !resetCompleted ? (
                    <>
                      <Text style={styles.label}>Reset code from your email</Text>
                      <TextInput
                        autoCapitalize="none"
                        autoCorrect={false}
                        onChangeText={setResetToken}
                        placeholder="Paste the one-time reset code"
                        placeholderTextColor={colors.placeholder}
                        style={styles.input}
                        value={resetToken}
                      />
                      <Text style={styles.label}>New password</Text>
                      <TextInput
                        autoCapitalize="none"
                        autoComplete="new-password"
                        onChangeText={setNewPassword}
                        placeholder="At least 12 characters"
                        placeholderTextColor={colors.placeholder}
                        secureTextEntry
                        style={styles.input}
                        value={newPassword}
                      />
                      <Text style={styles.label}>Confirm new password</Text>
                      <TextInput
                        autoCapitalize="none"
                        autoComplete="new-password"
                        onChangeText={setConfirmNewPassword}
                        placeholder="Enter the new password again"
                        placeholderTextColor={colors.placeholder}
                        secureTextEntry
                        style={styles.input}
                        value={confirmNewPassword}
                      />
                      <PrimaryButton
                        disabled={busy}
                        label={busy ? "Updating…" : "Update password"}
                        onPress={() => void handlePasswordReset()}
                      />
                    </>
                  ) : null}
                  <Pressable
                    onPress={() => {
                      setError("");
                      setNotice("");
                      setResetRequestSent(false);
                      setResetCompleted(false);
                      setResetToken("");
                      setNewPassword("");
                      setConfirmNewPassword("");
                      setIsRequestingReset(false);
                    }}
                  >
                    <Text style={styles.linkText}>Back to sign in</Text>
                  </Pressable>
                </>
              ) : isRegistering ? (
                <>
                  <Text style={styles.label}>Password</Text>
                  <TextInput
                    autoCapitalize="none"
                    autoComplete="new-password"
                    onChangeText={setPassword}
                    placeholder="At least 12 characters"
                    placeholderTextColor={colors.placeholder}
                    secureTextEntry
                    style={styles.input}
                    value={password}
                  />
                  <Text style={styles.label}>Confirm password</Text>
                  <TextInput
                    autoCapitalize="none"
                    autoComplete="new-password"
                    onChangeText={setConfirmPassword}
                    placeholder="Enter your password again"
                    placeholderTextColor={colors.placeholder}
                    secureTextEntry
                    style={styles.input}
                    value={confirmPassword}
                  />
                  {notice ? <Message tone="info" text={notice} /> : null}
                  {error ? <Message tone="error" text={error} /> : null}
                  <PrimaryButton
                    disabled={busy}
                    label={busy ? "Creating account…" : "Create account"}
                    onPress={() => void handleCreateAccount()}
                  />
                  <Pressable
                    onPress={() => {
                      setError("");
                      setNotice("");
                      setIsRegistering(false);
                    }}
                  >
                    <Text style={styles.linkText}>Already have an account? Sign in</Text>
                  </Pressable>
                </>
              ) : (
                <>
                  <Text style={styles.label}>Password</Text>
                  <TextInput
                    autoCapitalize="none"
                    onChangeText={setPassword}
                    placeholder="Your password"
                    placeholderTextColor={colors.placeholder}
                    secureTextEntry
                    style={styles.input}
                    value={password}
                  />
                  {notice ? <Message tone="info" text={notice} /> : null}
                  {error ? <Message tone="error" text={error} /> : null}
                  <PrimaryButton
                    disabled={busy}
                    label={busy ? "Signing in…" : "Sign in"}
                    onPress={() => void handleLogin()}
                  />
                  <PrimaryButton
                    label="Create an account"
                    onPress={() => {
                      setError("");
                      setNotice("");
                      setIsRequestingReset(false);
                      setIsRegistering(true);
                    }}
                    secondary
                  />
                  <Pressable
                    onPress={() => {
                      setError("");
                      setNotice("");
                      setResetRequestSent(false);
                      setIsRequestingReset(true);
                    }}
                  >
                    <Text style={styles.linkText}>Forgot password?</Text>
                  </Pressable>
                </>
              )}
            </>
          )}
        </View>
        <Pressable
          accessibilityRole="button"
          onPress={() => setShowPublicNews((visible) => !visible)}
          style={styles.loginGuideLink}
        >
          <Text style={styles.loginGuideLinkText}>
            {showPublicNews
              ? "Hide UPI safety updates"
              : "Read the latest UPI safety updates"}
          </Text>
        </Pressable>
        {showPublicNews ? (
          <ScamNewsView
            items={scamNews}
            checkedAt={newsCheckedAt}
            failedSources={newsFailedSources}
            loading={newsLoading}
            error={newsError}
            onOpenSource={(url) => {
              void Linking.openURL(url).catch(() =>
                setNewsError("Could not open the source. Check your connection."),
              );
            }}
            onRefresh={() => setNewsRefreshVersion((version) => version + 1)}
          />
        ) : null}
      </ScrollView>
    );
  }

  return (
    <View style={styles.app}>
      <StatusBar style="light" />
      <View style={styles.header}>
        <View>
          <Text style={styles.headerKicker}>UPI SHIELD</Text>
          <Text style={styles.headerTitle}>{title}</Text>
        </View>
        <Text style={styles.avatar}>
          {user.full_name.trim().charAt(0).toUpperCase() || "U"}
        </Text>
      </View>

      <ScrollView
        contentContainerStyle={styles.content}
        keyboardShouldPersistTaps="handled"
      >
        {error ? <Message tone="error" text={error} /> : null}
        {notice ? <Message tone="info" text={notice} /> : null}

        {screen === "dashboard" ? (
          <DashboardView
            dashboard={dashboard}
            email={user.email}
            onRefresh={() => {
              if (token) {
                void getDashboard(apiUrl, token)
                  .then(setDashboard)
                  .catch((refreshError: unknown) =>
                    setError(
                      refreshError instanceof Error
                        ? refreshError.message
                        : "Could not refresh the dashboard.",
                    ),
                  );
              }
            }}
          />
        ) : null}

        {screen === "guide" ? <GettingStartedView /> : null}
        {screen === "news" ? (
          <ScamNewsView
            items={scamNews}
            checkedAt={newsCheckedAt}
            failedSources={newsFailedSources}
            loading={newsLoading}
            error={newsError}
            onOpenSource={(url) => {
              void Linking.openURL(url).catch(() =>
                setNewsError("Could not open the source. Check your connection."),
              );
            }}
            onRefresh={() => setNewsRefreshVersion((version) => version + 1)}
          />
        ) : null}

        {screen === "check" ? (
          <View style={styles.card}>
            <FeatureHeading
              icon="🌐"
              title="Check a website or payment link"
            />
            <Text style={styles.bodyText}>
              Analyze a website and save the result to your dashboard, or run a quick check on a shared web or UPI link.
            </Text>
            <TextInput
              autoCapitalize="none"
              autoCorrect={false}
              multiline
              onChangeText={setTarget}
              placeholder="https://… or upi://pay?…"
              placeholderTextColor={colors.placeholder}
              style={[styles.input, styles.multiline]}
              value={target}
            />
            <Text style={styles.label}>Brand names to compare (optional)</Text>
            <TextInput
              autoCapitalize="none"
              onChangeText={setBrandKeywords}
              placeholder="Example: your bank, payment service"
              placeholderTextColor={colors.placeholder}
              style={styles.input}
              value={brandKeywords}
            />
            <PrimaryButton
              disabled={busy || !/^https?:\/\//i.test(target.trim())}
              label={busy ? "Checking…" : "Analyze and save website"}
              onPress={() => void handleWebsiteCapture()}
            />
            <PrimaryButton
              disabled={busy || !target.trim()}
              label={busy ? "Checking…" : "Quick link check"}
              onPress={() => void handleCheckLink()}
              secondary
            />
            {websiteDetection ? (
              <SavedCheckCard detection={websiteDetection} />
            ) : null}
            <RiskCard result={result} />
          </View>
        ) : null}

        {screen === "payment" ? (
          <View style={styles.card}>
            <FeatureHeading
              icon="🧾"
              title="Review a payment screenshot"
            />
            <Text style={styles.bodyText}>
              Choose a receipt image to check its readable payment wording.
              UPI Shield does not contact a bank or verify that money arrived.
            </Text>
            <PrimaryButton
              disabled={paymentBusy}
              label={paymentImage ? "Choose a different image" : "Choose screenshot"}
              onPress={() => void handleChoosePaymentScreenshot()}
              secondary
            />
            {paymentImage ? (
              <>
                <Image
                  accessibilityLabel="Selected payment screenshot preview"
                  source={{ uri: paymentImage.uri }}
                  style={styles.paymentPreview}
                  resizeMode="contain"
                />
                <PrimaryButton
                  disabled={paymentBusy}
                  label={paymentBusy ? "Reviewing…" : "Review screenshot"}
                  onPress={() => void handlePaymentScreenshotReview()}
                />
              </>
            ) : null}
            <Text style={styles.hint}>
              The image is processed for this check and is not saved by this
              feature. Never upload an image showing your UPI PIN or OTP.
            </Text>
            {paymentReview ? (
              <PaymentScreenshotReviewCard review={paymentReview} />
            ) : null}
            <Text style={styles.reportScope}>
              A screenshot cannot prove that money reached the recipient.
              Confirm the transaction in your bank or UPI app.
            </Text>
          </View>
        ) : null}

        {screen === "scan" ? (
          <View style={styles.card}>
            <FeatureHeading icon="▦" title="Scan before paying" />
            <Text style={styles.bodyText}>
              Point the camera at a QR code. UPI Shield checks web links or the payee address in supported UPI payment QR codes.
            </Text>
            {!cameraPermission?.granted ? (
              <PrimaryButton
                label="Allow camera and scan"
                onPress={() => void requestCameraPermission()}
              />
            ) : (
              <>
                <View style={styles.cameraFrame}>
                  <CameraView
                    barcodeScannerSettings={{ barcodeTypes: ["qr"] }}
                    onBarcodeScanned={scanned ? undefined : onBarcodeScanned}
                    style={StyleSheet.absoluteFill}
                  />
                </View>
                {busy ? (
                  <ActivityIndicator color={colors.mint} size="large" />
                ) : null}
                <PrimaryButton
                  label={scanned ? "Scan another QR" : "Reset scanner"}
                  onPress={() => {
                    setScanned(false);
                    setResult(null);
                    setError("");
                  }}
                  secondary
                />
              </>
            )}
            <RiskCard result={result} />
          </View>
        ) : null}

        {screen === "profile" ? <ProfileView user={user} /> : null}

        {screen === "admin" && user.is_admin ? (
          screenLoading ? (
            <LoadingCard label="Loading admin tools…" />
          ) : (
            <AdminView data={adminData} />
          )
        ) : null}

        {screen === "settings" ? (
          <View style={styles.card}>
            <Text style={styles.cardTitle}>Account</Text>
            <Text style={styles.bodyText}>
              Your UPI Shield connection is configured automatically.
            </Text>
            <Text style={styles.profileEmail}>{user.email}</Text>
            <PrimaryButton label="Sign out" onPress={() => void handleLogout()} secondary />
            <Text style={styles.hint}>
              Your account is managed through the UPI Shield website.
            </Text>
          </View>
        ) : null}
      </ScrollView>

      <ScrollView
        horizontal
        showsHorizontalScrollIndicator={false}
        style={styles.tabBar}
        contentContainerStyle={styles.tabBarContent}
      >
        <Tab active={screen === "dashboard"} icon="🗂️" label="Checks" onPress={() => setScreen("dashboard")} />
        <Tab active={screen === "news"} icon="📰" label="Updates" onPress={() => setScreen("news")} />
        <Tab active={screen === "guide"} icon="💡" label="Guide" onPress={() => setScreen("guide")} />
        <Tab active={screen === "profile"} icon="👤" label="Profile" onPress={() => setScreen("profile")} />
        <Tab active={screen === "check"} icon="🌐" label="Analyze" onPress={() => setScreen("check")} />
        <Tab active={screen === "payment"} icon="🧾" label="Payment" onPress={() => setScreen("payment")} />
        <Tab active={screen === "scan"} icon="▦" label="Scan QR" onPress={() => setScreen("scan")} />
        {user.is_admin ? (
          <Tab active={screen === "admin"} icon="📊" label="Admin" onPress={() => setScreen("admin")} />
        ) : null}
        <Tab active={screen === "settings"} icon="⚙️" label="Settings" onPress={() => setScreen("settings")} />
      </ScrollView>
    </View>
  );
}

function ScamNewsView({
  checkedAt,
  error,
  failedSources,
  items,
  loading,
  onOpenSource,
  onRefresh,
}: {
  checkedAt: string | null;
  error: string;
  failedSources: string[];
  items: ScamNewsItem[];
  loading: boolean;
  onOpenSource: (url: string) => void;
  onRefresh: () => void;
}) {
  return (
    <View style={styles.card}>
      <Text style={styles.welcomeKicker}>SOURCE-LINKED · UNVERIFIED</Text>
      <Text style={styles.welcomeTitle}>UPI safety updates</Text>
      <Text style={styles.bodyText}>
        Headlines are collected from source feeds. UPI Shield has not
        independently verified each report; a headline is not proof that a
        payment request is fraudulent.
      </Text>
      {checkedAt ? (
        <Text style={styles.newsMeta}>
          Last feed check:{" "}
          {new Date(checkedAt).toLocaleString("en-IN", {
            timeZone: "Asia/Kolkata",
          })}{" "}
          IST
        </Text>
      ) : null}
      {failedSources.length > 0 ? (
        <Message
          tone="info"
          text={`Some news sources could not be refreshed: ${failedSources.join(", ")}.`}
        />
      ) : null}
      {error ? <Message tone="error" text={error} /> : null}
      <PrimaryButton
        disabled={loading}
        label={loading ? "Refreshing…" : "Refresh updates"}
        onPress={onRefresh}
        secondary
      />
      {!loading && !error && items.length === 0 ? (
        <Text style={styles.bodyText}>
          {checkedAt
            ? "No matching headlines were found in the latest feed check."
            : "No scheduled news check has completed yet."}{" "}
          This does not mean no scams are occurring.
        </Text>
      ) : null}
      {items.map((item) => (
        <View key={item.id} style={styles.newsCard}>
          {item.image_url ? (
            <Image
              accessibilityLabel="Source-provided news image"
              source={{ uri: item.image_url }}
              style={styles.newsImage}
              resizeMode="cover"
            />
          ) : (
            <View
              accessibilityLabel="UPI Shield news illustration"
              style={styles.newsArt}
            >
              <Text style={styles.newsArtMark} accessibilityElementsHidden>
                U
              </Text>
              <Text style={styles.newsArtLabel}>PAYMENT SAFETY UPDATE</Text>
            </View>
          )}
          <View style={styles.newsCopy}>
            <Text style={styles.newsStatus}>UNVERIFIED REPORT</Text>
            <Text style={styles.newsTitle}>{item.title}</Text>
            <Text style={styles.newsMeta}>
              {item.source_name}
              {item.published_at
                ? ` · ${new Date(item.published_at).toLocaleDateString("en-IN", {
                    timeZone: "Asia/Kolkata",
                  })}`
                : ""}
            </Text>
            <Pressable
              accessibilityRole="link"
              onPress={() => onOpenSource(item.source_url)}
              style={styles.newsLink}
            >
              <Text style={styles.linkText}>Read original report ↗</Text>
            </Pressable>
          </View>
        </View>
      ))}
    </View>
  );
}

function DashboardView({
  dashboard,
  email,
  onRefresh,
}: {
  dashboard: Dashboard | null;
  email: string;
  onRefresh: () => void;
}) {
  return (
    <>
      <View style={styles.welcomeCard}>
        <Text style={styles.welcomeKicker}>SIGNED IN</Text>
        <Text style={styles.welcomeTitle}>Welcome back</Text>
        <Text style={styles.bodyText}>{email}</Text>
      </View>
      <View style={styles.statsRow}>
        <Stat label="Checks" value={dashboard?.totals.detections ?? "N/A"} />
        <Stat label="Phishing" value={dashboard?.totals.phishing ?? "N/A"} danger />
        <Stat label="Suspicious" value={dashboard?.totals.suspicious ?? "N/A"} warning />
      </View>
      <View style={styles.card}>
        <View style={styles.rowBetween}>
          <Text style={styles.cardTitle}>Recent detections</Text>
          <Pressable onPress={onRefresh}>
            <Text style={styles.linkText}>Refresh</Text>
          </Pressable>
        </View>
        {!dashboard ? (
          <Text style={styles.bodyText}>Loading dashboard…</Text>
        ) : dashboard.recent.length === 0 ? (
          <Text style={styles.bodyText}>No saved detections yet.</Text>
        ) : (
          dashboard.recent.map((item) => (
            <View key={item.id} style={styles.detectionRow}>
              <View style={styles.flex}>
                <Text numberOfLines={1} style={styles.detectionUrl}>{item.url}</Text>
                <Text style={styles.detectionMeta}>
                  {item.verdict} · {Math.round(item.score * 100)} / 100 risk score
                </Text>
              </View>
              <RiskDot verdict={item.verdict} />
            </View>
          ))
        )}
        <Text style={styles.hint}>
          One-time link and QR checks are not saved to this detection list.
        </Text>
      </View>
      <Text style={styles.disclaimer}>
        A low or unknown result is not proof that a link, QR code, or payee is safe.
      </Text>
    </>
  );
}

function LoadingCard({ label }: { label: string }) {
  return (
    <View style={[styles.card, styles.loadingCard]}>
      <ActivityIndicator color={colors.mint} size="small" />
      <Text style={styles.bodyText}>{label}</Text>
    </View>
  );
}

function GettingStartedView() {
  const [linkError, setLinkError] = useState("");
  const steps = [
    {
      symbol: "🌐",
      title: "Analyze a website",
      description:
        "Enter an authorized HTTPS address and choose Analyze and save website. Review the saved result and its supporting signals.",
    },
    {
      symbol: "🔗",
      title: "Quick-check a link",
      description:
        "Paste a web or supported UPI link and choose Quick link check. It requests a result from the UPI Shield service.",
    },
    {
      symbol: "▦",
      title: "Scan a QR code",
      description:
        "Allow camera access, scan the code, and review the result before taking action. Scanning never approves or starts a payment.",
    },
    {
      symbol: "🧾",
      title: "Review a payment screenshot",
      description:
        "Choose a receipt image to review visible payment wording. The image is not saved by this feature, and the result cannot confirm that funds arrived.",
    },
    {
      symbol: "🗂️",
      title: "Review saved checks",
      description:
        "Use Checks to review saved website analyses and their available evidence.",
    },
    {
      symbol: "👤",
      title: "Manage your account",
      description:
        "Profile shows your account information. Settings includes sign-out. Admin tools appear only for the designated admin account.",
    },
  ];
  const websiteFeatures = [
    { symbol: "🖼️", title: "Website screenshot analysis" },
    { symbol: "📱", title: "Android app-file inspection" },
    { symbol: "📄", title: "Downloadable PDF reports" },
    {
      symbol: "🏦",
      title: "Provider references and source-linked scam advisories",
    },
    { symbol: "💬", title: "Feedback and scam-report forms" },
    { symbol: "🧩", title: "Browser extension for supported clicked links" },
  ];

  function openWebsite(path: string) {
    setLinkError("");
    if (!mobileEndpoints.webUrl) {
      setLinkError("The website address is not configured for this app.");
      return;
    }
    void Linking.openURL(`${mobileEndpoints.webUrl}${path}`).catch(() =>
      setLinkError("Could not open the website. Check your connection and try again."),
    );
  }

  return (
    <>
      <View style={styles.welcomeCard}>
        <Text style={styles.welcomeKicker}>UPI SHIELD GUIDE</Text>
        <Text style={styles.welcomeTitle}>What each feature does</Text>
        <Text style={styles.bodyText}>
          UPI Shield highlights available warning signs to help you make an
          informed decision. It cannot guarantee that a site, QR code, or payee
          is safe.
        </Text>
      </View>
      <View style={styles.card}>
        {steps.map((step) => (
          <View key={step.title} style={styles.featureStep}>
            <View style={styles.featureMark}>
              <Text style={styles.featureMarkText}>{step.symbol}</Text>
            </View>
            <View style={styles.featureStepCopy}>
              <Text style={styles.workItemTitle}>{step.title}</Text>
              <Text style={styles.bodyText}>{step.description}</Text>
            </View>
          </View>
        ))}
      </View>
      <View style={styles.card}>
        <Text style={styles.welcomeKicker}>WEBSITE FEATURES</Text>
        <Text style={styles.cardTitle}>More tools on the website</Text>
        <Text style={styles.bodyText}>
          These tools are not currently in the Android app:
        </Text>
        {websiteFeatures.map((feature) => (
          <View key={feature.title} style={styles.featureStep}>
            <View style={styles.featureMark}>
              <Text style={styles.featureMarkText}>{feature.symbol}</Text>
            </View>
            <Text style={styles.websiteFeatureTitle}>{feature.title}</Text>
          </View>
        ))}
        <PrimaryButton
          label="Open website tools"
          onPress={() => openWebsite("/")}
          secondary
        />
        {linkError ? (
          <Text accessibilityRole="alert" style={styles.errorText}>
            {linkError}
          </Text>
        ) : null}
      </View>
      <View style={styles.card}>
        <Text style={styles.cardTitle}>Stay safe</Text>
        <Text style={styles.bodyText}>
          Never share your UPI PIN, password, or sign-in code. Do not approve a
          payment as part of a check. Verify payment requests with the intended
          recipient through a separate trusted channel.
        </Text>
      </View>
      <View style={styles.card}>
        <Text style={styles.cardTitle}>Learn more and share feedback</Text>
        <Text style={styles.bodyText}>
          Open the UPI Shield website for product guidance, verified scam
          advisories, and private feedback or scam-report forms.
        </Text>
        {[
          { icon: "🛡️", label: "About UPI Shield", path: "/about" },
          { icon: "⚠️", label: "Scam advisories", path: "/alerts" },
          { icon: "💬", label: "Feedback and scam reports", path: "/community" },
        ].map((item) => (
          <Pressable
            key={item.path}
            style={[styles.button, styles.buttonSecondary]}
            onPress={() => openWebsite(item.path)}
          >
            <Text style={styles.websiteLinkIcon} accessibilityElementsHidden>
              {item.icon}
            </Text>
            <Text style={[styles.buttonText, styles.buttonSecondaryText]}>
              {item.label}
            </Text>
          </Pressable>
        ))}
        {linkError ? (
          <Text accessibilityRole="alert" style={styles.errorText}>
            {linkError}
          </Text>
        ) : null}
      </View>
    </>
  );
}

function SavedCheckCard({ detection }: { detection: WebsiteDetection }) {
  return (
    <View style={styles.reportCard}>
      <Text style={styles.reportEyebrow}>SAVED WEBSITE CHECK · #{detection.id}</Text>
      <Text style={styles.reportTitle}>{detection.verdict}</Text>
      <Text style={styles.score}>
        {Math.round(Math.max(0, Math.min(1, detection.score)) * 100)} / 100
      </Text>
      <Text style={styles.scoreLabel}>Risk score · not a probability</Text>
      <Text style={styles.detectionUrl}>{detection.url}</Text>
    </View>
  );
}

function ProfileView({ user }: { user: Analyst }) {
  const accountType =
    user.account_type === "student" ? "Student" : "Working professional";
  const details =
    user.account_type === "student"
      ? [
          ["School, college, or university", user.institution],
          ["School year or session", user.academic_session],
          ["Department or field of study", user.department],
          ["Course or program", user.course],
          ["Current year of study", user.study_year],
        ]
      : [
          ["Company or employer", user.employer],
          ["Department or team", user.department],
          ["Job title", user.job_title],
          ["Work arrangement", user.employment_type],
          ["Employee or staff ID", user.employee_id],
        ];
  return (
    <>
      <View style={styles.welcomeCard}>
        <Text style={styles.welcomeKicker}>YOUR DETAILS</Text>
        <Text style={styles.welcomeTitle}>My profile</Text>
        <Text style={styles.bodyText}>
          {accountType} · {user.email}
        </Text>
      </View>
      <View style={styles.card}>
        <Text style={styles.cardTitle}>About you</Text>
        <InfoRow label="Full name" value={user.full_name} />
        <InfoRow label="Email address" value={user.email} />
        <InfoRow label="Mobile number" value={user.mobile_number} />
        <InfoRow label="Email status" value={user.is_verified ? "Confirmed" : "Not confirmed"} />
        <InfoRow
          label="Account created"
          value={user.created_at ? new Date(user.created_at).toLocaleDateString() : ""}
        />
      </View>
      <View style={styles.card}>
        <Text style={styles.cardTitle}>{accountType} details</Text>
        {details.map(([label, value]) => (
          <InfoRow key={label} label={label} value={value} />
        ))}
        {user.account_type === "student" ? (
          <Text style={styles.hint}>
            {user.has_student_id_document
              ? "A student ID card is saved to your account. View it from the website dashboard."
              : "No student ID card has been added."}
          </Text>
        ) : null}
      </View>
    </>
  );
}

function InfoRow({ label, value }: { label: string; value: string | null | undefined }) {
  return (
    <View style={styles.infoRow}>
      <Text style={styles.infoLabel}>{label}</Text>
      <Text style={styles.infoValue}>{value || "Not provided"}</Text>
    </View>
  );
}

const workStatusLabels: Record<AdminWorkItem["status"], string> = {
  complete: "Complete",
  implemented: "Implemented",
  open: "Open",
  in_progress: "In progress",
  blocked: "Blocked",
  needs_verification: "Needs verification",
  audit: "Needs audit",
};

const verificationLabels: Record<AdminWorkItem["verification"], string> = {
  confirmed: "Confirmed",
  partial: "Partly verified",
  pending: "Not yet verified",
  blocked: "Verification blocked",
};

function AdminWorkItemCard({ item }: { item: AdminWorkItem }) {
  return (
    <View style={styles.workItem}>
      <Text style={styles.workItemTitle}>{item.title}</Text>
      <Text style={styles.workItemMeta}>
        {item.area}
        {item.priority ? ` · ${item.priority.toUpperCase()} priority` : ""}
        {` · ${workStatusLabels[item.status]} · ${verificationLabels[item.verification]}`}
      </Text>
      <Text style={styles.bodyText}>{item.summary}</Text>
      <Text style={styles.workSectionLabel}>Evidence and status basis</Text>
      <Text style={styles.workCriteria}>{item.evidence}</Text>
      <Text style={styles.workSectionLabel}>
        {item.kind === "completed" ? "Completion details" : "Next steps / acceptance criteria"}
      </Text>
      {item.acceptance_criteria.map((criterion) => (
        <View key={criterion} style={styles.workCriteriaRow}>
          <View style={styles.workCriteriaBullet} />
          <Text style={styles.workCriteria}>{criterion}</Text>
        </View>
      ))}
    </View>
  );
}

function AdminWorkItemGroup({
  title,
  items,
}: {
  title: string;
  items: AdminWorkItem[];
}) {
  return (
    <View style={styles.workGroup}>
      <View style={styles.rowBetween}>
        <Text style={styles.workGroupTitle}>{title}</Text>
        <Text style={styles.workGroupCount}>{items.length}</Text>
      </View>
      {items.length > 0 ? (
        items.map((item) => <AdminWorkItemCard item={item} key={item.id} />)
      ) : (
        <Text style={styles.bodyText}>No items in this section.</Text>
      )}
    </View>
  );
}

function AdminView({
  data,
}: {
  data: {
    overview: AdminOverview;
    users: AdminUser[];
    events: AdminEvent[];
    work_items: AdminWorkItem[];
    work_items_as_of: string;
  } | null;
}) {
  if (!data) {
    return (
      <View style={styles.card}>
        <Text style={styles.cardTitle}>Admin tools</Text>
        <Text style={styles.bodyText}>Admin information is not available.</Text>
      </View>
    );
  }
  const { overview, users, events, work_items, work_items_as_of } = data;
  const completedItems = work_items.filter((item) => item.kind === "completed");
  const featureItems = work_items.filter((item) => item.kind === "feature");
  const followUpItems = work_items.filter((item) => item.kind === "follow_up");
  return (
    <>
      <View style={styles.welcomeCard}>
        <Text style={styles.welcomeKicker}>ADMIN AREA</Text>
        <Text style={styles.welcomeTitle}>Admin tools</Text>
        <Text style={styles.bodyText}>
          Account totals, sign-ins, website checks, and recent activity.
        </Text>
      </View>
      <View style={styles.card}>
        <Text style={styles.cardTitle}>Project status</Text>
        <Text style={styles.bodyText}>
          Completed work, product features, and remaining follow-ups. Status
          reviewed {work_items_as_of}.
        </Text>
        <Text style={styles.workStatusNote}>
          Implemented means code is present; verification is tracked separately.
        </Text>
        <AdminWorkItemGroup title="Completed work" items={completedItems} />
        <AdminWorkItemGroup title="Feature inventory" items={featureItems} />
        <AdminWorkItemGroup title="Remaining work" items={followUpItems} />
      </View>
      <View style={styles.statsRow}>
        <Stat label="Accounts" value={overview.accounts.total} />
        <Stat label="Page views" value={overview.visits.page_views_in_retention_window} />
        <Stat label="Sign-ins" value={overview.logins_in_retention_window} />
      </View>
      <View style={styles.statsRow}>
        <Stat label="Checks stored" value={overview.detections_stored} />
        <Stat label="Email confirmed" value={overview.accounts.verified} />
        <Stat label="Pending" value={overview.accounts.pending_email_confirmation} warning />
      </View>
      <View style={styles.card}>
        <Text style={styles.cardTitle}>Accounts</Text>
        {users.map((item) => (
          <View key={item.id} style={styles.detectionRow}>
            <View style={styles.flex}>
              <Text numberOfLines={1} style={styles.detectionUrl}>{item.full_name || item.email}</Text>
              <Text style={styles.detectionMeta}>
                {item.email} · {item.email_verified ? "Confirmed" : "Pending"} · {item.login_count} sign-ins
              </Text>
            </View>
          </View>
        ))}
      </View>
      <View style={styles.card}>
        <Text style={styles.cardTitle}>Recent activity</Text>
        {events.length === 0 ? (
          <Text style={styles.bodyText}>No recent activity recorded.</Text>
        ) : (
          events.slice(0, 20).map((event) => (
            <View key={event.id} style={styles.detectionRow}>
              <View style={styles.flex}>
                <Text style={styles.detectionUrl}>{event.event_type.replaceAll("_", " ")}</Text>
                <Text style={styles.detectionMeta}>
                  {event.user_name || event.user_email || "System"}
                  {event.created_at ? ` · ${new Date(event.created_at).toLocaleString()}` : ""}
                </Text>
              </View>
            </View>
          ))
        )}
      </View>
    </>
  );
}

function RiskCard({ result }: { result: RiskResult | null }) {
  if (!result) return null;
  const score =
    typeof result.score === "number"
      ? `${Math.round(Math.max(0, Math.min(1, result.score)) * 100)} / 100`
      : "Not available";
  const title =
    result.status === "blocked"
      ? result.verdict === "phishing"
        ? "High-risk match"
        : "Risk signal found"
      : result.status === "unknown"
        ? "No known threat match"
        : "Check unavailable";
  const signals = result.report?.signals ?? [];
  const providerMatches = [
    ...(result.report?.provider_reference?.matches ?? []),
    ...(result.report?.provider_references ?? []),
  ];

  return (
    <View style={[styles.reportCard, result.status === "blocked" && styles.reportDanger]}>
      <Text style={styles.reportEyebrow}>UPI SHIELD CHECK</Text>
      <Text style={styles.reportTitle}>{title}</Text>
      <Text style={styles.score}>{score}</Text>
      <Text style={styles.scoreLabel}>
        {result.score_label || "Risk score unavailable"} · not a probability
      </Text>
      {result.reason ? <Text style={styles.bodyText}>{result.reason}</Text> : null}
      {result.report?.payee_name || result.report?.payee_vpa ? (
        <View style={styles.payeeBox}>
          <Text style={styles.payeeText}>
            Payee: {result.report.payee_name || "Name not provided"}
          </Text>
          {result.report.payee_vpa ? (
            <Text style={styles.payeeText}>UPI ID: {result.report.payee_vpa}</Text>
          ) : null}
          {result.report.amount ? (
            <Text style={styles.payeeText}>
              Amount: {result.report.amount} {result.report.currency || ""}
            </Text>
          ) : null}
        </View>
      ) : null}
      {providerMatches.length ? (
        <View style={styles.payeeBox}>
          <Text style={styles.payeeText}>Provider reference, not a safety verdict</Text>
          {providerMatches.map((provider) => (
            <Text key={provider.id} style={styles.payeeText}>
              {provider.name} matches {provider.matched_by === "upi_handle_suffix"
                ? `@${provider.matched_value}`
                : provider.matched_value}. Reference reviewed{" "}
              {provider.reviewed_on}.
            </Text>
          ))}
          <Text style={styles.reportScope}>
            {result.report?.provider_reference?.caveat ||
              "Provider attribution does not establish regulatory approval or verify the page, recipient, or payment request."}
          </Text>
        </View>
      ) : null}
      {signals.map((signal, index) => (
        <Text key={`${index}-${signal}`} style={styles.signal}>• {signal}</Text>
      ))}
      {result.report?.scope ? (
        <Text style={styles.reportScope}>{result.report.scope}</Text>
      ) : null}
    </View>
  );
}

function PaymentScreenshotReviewCard({
  review,
}: {
  review: PaymentScreenshotReview;
}) {
  const title = {
    analysis_unavailable: "Text review unavailable",
    not_enough_text: "Not enough readable text",
    not_payment_receipt: "No payment receipt text found",
    warning_signs_detected: "Warning wording found",
    payment_text_detected: "Payment-related text found",
  }[review.assessment];

  return (
    <View style={styles.reportCard}>
      <Text style={styles.reportEyebrow}>SCREENSHOT TEXT REVIEW</Text>
      <Text style={styles.reportTitle}>{title}</Text>
      {review.visible_status !== "not_detected" ? (
        <Text style={styles.bodyText}>
          Visible status: {review.visible_status === "success_claimed"
            ? "the screenshot claims success"
            : "pending or failed"}
        </Text>
      ) : null}
      {review.amount ? (
        <Text style={styles.signal}>Visible amount: {review.amount}</Text>
      ) : null}
      {review.masked_upi_id ? (
        <Text style={styles.signal}>UPI ID in image: {review.masked_upi_id}</Text>
      ) : null}
      {review.reference_last_four ? (
        <Text style={styles.signal}>
          Reference ending: {review.reference_last_four}
        </Text>
      ) : null}
      {review.signals.map((signal, index) => (
        <Text key={`${index}-${signal}`} style={styles.signal}>
          {signal}
        </Text>
      ))}
      <Text style={styles.reportScope}>{review.notice}</Text>
    </View>
  );
}

function PrimaryButton({
  disabled,
  label,
  onPress,
  secondary = false,
}: {
  disabled?: boolean;
  label: string;
  onPress: () => void;
  secondary?: boolean;
}) {
  return (
    <Pressable
      disabled={disabled}
      onPress={onPress}
      style={[
        styles.button,
        secondary && styles.buttonSecondary,
        disabled && styles.buttonDisabled,
      ]}
    >
      <Text style={[styles.buttonText, secondary && styles.buttonSecondaryText]}>
        {label}
      </Text>
    </Pressable>
  );
}

function Message({ text, tone }: { text: string; tone: "error" | "info" }) {
  return (
    <View style={[styles.message, tone === "error" ? styles.errorMessage : styles.infoMessage]}>
      <Text style={styles.messageText}>{text}</Text>
    </View>
  );
}

function Stat({
  danger = false,
  label,
  value,
  warning = false,
}: {
  danger?: boolean;
  label: string;
  value: number | string;
  warning?: boolean;
}) {
  return (
    <View style={styles.stat}>
      <Text style={[styles.statValue, danger && styles.dangerText, warning && styles.warningText]}>
        {value}
      </Text>
      <Text style={styles.statLabel}>{label}</Text>
    </View>
  );
}

function RiskDot({ verdict }: { verdict: string }) {
  return (
    <View
      style={[
        styles.riskDot,
        verdict === "phishing" ? styles.dotDanger : styles.dotWarning,
      ]}
    />
  );
}

function Tab({
  active,
  icon,
  label,
  onPress,
}: {
  active: boolean;
  icon: string;
  label: string;
  onPress: () => void;
}) {
  return (
    <Pressable
      accessibilityRole="button"
      accessibilityLabel={label}
      accessibilityState={{ selected: active }}
      onPress={onPress}
      style={[styles.tab, active && styles.tabActive]}
    >
      <Text style={[styles.tabIcon, active && styles.tabIconActive]}>{icon}</Text>
      <Text style={[styles.tabLabel, active && styles.tabLabelActive]}>{label}</Text>
      {active ? <View style={styles.tabIndicator} /> : null}
    </Pressable>
  );
}

function FeatureHeading({ icon, title }: { icon: string; title: string }) {
  return (
    <View style={styles.featureHeading}>
      <View style={styles.featureHeadingIcon}>
        <Text style={styles.featureHeadingGlyph} accessibilityElementsHidden>
          {icon}
        </Text>
      </View>
      <Text style={styles.cardTitle}>{title}</Text>
    </View>
  );
}

const colors = {
  background: "#090f13",
  panel: "#111a20",
  panelAlt: "#17232a",
  border: "#2b3a42",
  mint: "#45e6d0",
  primary: "#c8ff4d",
  text: "#e6efec",
  muted: "#b3c1c3",
  placeholder: "#9aacae",
  gold: "#ffc15a",
  red: "#ff7180",
  hero: "#0c1419",
  heroText: "#e6efec",
  heroMuted: "#b3c1c3",
  heroAccent: "#45e6d0",
  dangerSurface: "#31191e",
  dangerBorder: "#7c3b45",
  infoSurface: "#14262a",
};

const styles = StyleSheet.create({
  app: { flex: 1, backgroundColor: colors.background },
  centered: {
    flex: 1,
    gap: 14,
    alignItems: "center",
    justifyContent: "center",
    backgroundColor: colors.background,
  },
  loginPage: {
    flexGrow: 1,
    gap: 14,
    padding: 20,
    paddingTop: 30,
    paddingBottom: 40,
    backgroundColor: colors.background,
  },
  loginHero: {
    padding: 22,
    borderRadius: 20,
    backgroundColor: colors.hero,
  },
  loginBrandRow: { flexDirection: "row", alignItems: "center", gap: 12 },
  loginEyebrow: {
    color: colors.heroAccent,
    fontSize: 12,
    fontWeight: "800",
    letterSpacing: 1.2,
    marginTop: 26,
  },
  loginHeadline: {
    color: colors.heroText,
    fontSize: 25,
    fontWeight: "800",
    letterSpacing: -0.5,
    marginTop: 8,
  },
  brandMark: {
    width: 52,
    height: 52,
    borderRadius: 8,
    alignItems: "center",
    justifyContent: "center",
    backgroundColor: colors.panelAlt,
    marginBottom: 0,
  },
  brandLetter: { color: colors.mint, fontSize: 28, fontWeight: "900" },
  brandTitle: { color: colors.heroText, fontSize: 21, fontWeight: "800" },
  loginSubtitle: { color: colors.heroMuted, fontSize: 14, lineHeight: 22, marginTop: 8 },
  loginGuideLink: { alignSelf: "flex-start", marginTop: 12, paddingVertical: 5 },
  loginGuideLinkText: { color: colors.heroAccent, fontSize: 13, fontWeight: "800" },
  loginFormCard: {
    padding: 20,
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 20,
    backgroundColor: colors.panel,
  },
  loginCardKicker: {
    color: colors.mint,
    fontSize: 12,
    fontWeight: "800",
    letterSpacing: 1.2,
  },
  loginCardTitle: {
    color: colors.text,
    fontSize: 26,
    fontWeight: "800",
    marginTop: 7,
    marginBottom: 8,
  },
  mfaPanel: {
    gap: 8,
    marginTop: 4,
    padding: 13,
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 15,
    backgroundColor: colors.panelAlt,
  },
  header: {
    minHeight: 94,
    paddingHorizontal: 20,
    paddingTop: 30,
    paddingBottom: 14,
    alignItems: "center",
    justifyContent: "space-between",
    flexDirection: "row",
    borderBottomWidth: 1,
    borderBottomColor: colors.border,
    backgroundColor: colors.panel,
  },
  headerKicker: { color: colors.mint, fontSize: 12, fontWeight: "900", letterSpacing: 1.5 },
  headerTitle: { color: colors.text, fontSize: 23, fontWeight: "800", marginTop: 4 },
  avatar: {
    width: 42,
    height: 42,
    borderRadius: 21,
    overflow: "hidden",
    textAlign: "center",
    textAlignVertical: "center",
    color: colors.mint,
    backgroundColor: colors.panelAlt,
    fontSize: 18,
    fontWeight: "800",
  },
  content: { padding: 18, paddingBottom: 30, gap: 14 },
  label: { color: colors.text, fontSize: 13, fontWeight: "700", marginBottom: 7, marginTop: 14 },
  input: {
    minHeight: 50,
    paddingHorizontal: 14,
    paddingVertical: 12,
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 13,
    backgroundColor: colors.panel,
    color: colors.text,
    fontSize: 15,
  },
  multiline: { minHeight: 106, textAlignVertical: "top", marginTop: 16, marginBottom: 14 },
  hint: { color: colors.mint, fontSize: 13, fontWeight: "700", lineHeight: 19, marginTop: 9 },
  errorText: { color: colors.red, fontSize: 13, fontWeight: "800", lineHeight: 19, marginTop: 8 },
  bodyText: { color: colors.muted, fontSize: 14, lineHeight: 21, marginTop: 8 },
  muted: { color: colors.muted, fontSize: 14 },
  card: {
    padding: 17,
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 18,
    backgroundColor: colors.panel,
    marginBottom: 2,
  },
  cardTitle: { color: colors.text, fontSize: 17, fontWeight: "800" },
  workItem: {
    marginTop: 16,
    paddingTop: 14,
    borderTopWidth: 1,
    borderTopColor: colors.border,
  },
  featureStep: {
    flexDirection: "row",
    alignItems: "flex-start",
    gap: 12,
    marginTop: 15,
    paddingTop: 14,
    borderTopWidth: 1,
    borderTopColor: colors.border,
  },
  featureStepCopy: { flex: 1 },
  featureMark: {
    width: 46,
    height: 46,
    flexShrink: 0,
    alignItems: "center",
    justifyContent: "center",
    borderWidth: 1,
    borderColor: "#45e6d066",
    borderRadius: 14,
    backgroundColor: colors.infoSurface,
  },
  featureMarkText: {
    color: colors.mint,
    fontSize: 19,
    fontWeight: "700",
  },
  featureHeading: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
    marginBottom: 2,
  },
  featureHeadingIcon: {
    width: 44,
    height: 44,
    flexShrink: 0,
    alignItems: "center",
    justifyContent: "center",
    borderWidth: 1,
    borderColor: "#45e6d066",
    borderRadius: 14,
    backgroundColor: colors.infoSurface,
  },
  featureHeadingGlyph: { color: colors.mint, fontSize: 19 },
  websiteLinkIcon: {
    width: 28,
    marginRight: 8,
    color: colors.mint,
    fontSize: 17,
    textAlign: "center",
  },
  websiteFeatureTitle: {
    flex: 1,
    color: colors.primary,
    fontSize: 14,
    fontWeight: "800",
    lineHeight: 20,
  },
  workGroup: {
    marginTop: 18,
    paddingTop: 14,
    borderTopWidth: 1,
    borderTopColor: colors.border,
  },
  workGroupTitle: { color: colors.text, fontSize: 14, fontWeight: "800" },
  workGroupCount: { color: colors.primary, fontSize: 12, fontWeight: "800" },
  workItemTitle: { color: colors.text, fontSize: 14, fontWeight: "800", lineHeight: 20 },
  workItemMeta: {
    color: colors.mint,
    fontSize: 12,
    fontWeight: "800",
    marginTop: 5,
    textTransform: "capitalize",
  },
  workStatusNote: { color: colors.muted, fontSize: 13, fontWeight: "600", lineHeight: 19, marginTop: 7 },
  workSectionLabel: {
    color: colors.text,
    fontSize: 13,
    fontWeight: "800",
    marginTop: 10,
  },
  workCriteriaRow: {
    flexDirection: "row",
    alignItems: "flex-start",
    gap: 8,
    marginTop: 7,
  },
  workCriteriaBullet: {
    width: 5,
    height: 5,
    marginTop: 7,
    borderRadius: 3,
    backgroundColor: colors.mint,
  },
  workCriteria: { flex: 1, color: colors.muted, fontSize: 13, lineHeight: 19 },
  welcomeCard: {
    padding: 20,
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 18,
    backgroundColor: colors.panelAlt,
  },
  welcomeKicker: { color: colors.mint, fontWeight: "900", letterSpacing: 1.3, fontSize: 12 },
  welcomeTitle: { color: colors.text, fontWeight: "800", fontSize: 23, marginTop: 8 },
  statsRow: { flexDirection: "row", gap: 9 },
  stat: {
    flex: 1,
    minHeight: 84,
    justifyContent: "center",
    alignItems: "center",
    padding: 9,
    borderRadius: 14,
    backgroundColor: colors.panel,
    borderWidth: 1,
    borderColor: colors.border,
  },
  statValue: { color: colors.mint, fontSize: 22, fontWeight: "900" },
  statLabel: { color: colors.muted, fontSize: 12, fontWeight: "700", marginTop: 5 },
  dangerText: { color: colors.red },
  warningText: { color: colors.gold },
  rowBetween: { flexDirection: "row", alignItems: "center", justifyContent: "space-between" },
  linkText: { color: colors.mint, fontWeight: "700" },
  newsMeta: { color: colors.muted, fontSize: 12, lineHeight: 18, marginTop: 8 },
  newsCard: {
    overflow: "hidden",
    borderRadius: 16,
    borderWidth: 1,
    borderColor: colors.border,
    backgroundColor: colors.panelAlt,
  },
  newsImage: { width: "100%", height: 150, backgroundColor: colors.panel },
  newsArt: {
    minHeight: 116,
    alignItems: "center",
    justifyContent: "center",
    backgroundColor: colors.panel,
    borderBottomWidth: 1,
    borderColor: colors.border,
  },
  newsArtMark: { color: colors.mint, fontSize: 46, fontWeight: "900" },
  newsArtLabel: {
    color: colors.muted,
    fontSize: 10,
    fontWeight: "800",
    letterSpacing: 1.2,
    marginTop: 2,
  },
  newsCopy: { padding: 14 },
  newsStatus: { color: colors.gold, fontSize: 10, fontWeight: "900", letterSpacing: 1 },
  newsTitle: { color: colors.text, fontSize: 15, fontWeight: "800", lineHeight: 22, marginTop: 7 },
  newsLink: { alignSelf: "flex-start", marginTop: 10, paddingVertical: 5 },
  detectionRow: {
    flexDirection: "row",
    alignItems: "center",
    gap: 12,
    paddingVertical: 12,
    borderBottomWidth: 1,
    borderBottomColor: colors.border,
  },
  flex: { flex: 1 },
  detectionUrl: { color: colors.text, fontWeight: "700", fontSize: 13 },
  detectionMeta: { color: colors.mint, fontSize: 12, fontWeight: "700", marginTop: 5, textTransform: "capitalize" },
  riskDot: { width: 10, height: 10, borderRadius: 5 },
  dotDanger: { backgroundColor: colors.red },
  dotWarning: { backgroundColor: colors.gold },
  disclaimer: { color: colors.muted, fontSize: 13, fontWeight: "600", lineHeight: 19, paddingHorizontal: 3 },
  button: {
    minHeight: 50,
    marginTop: 14,
    flexDirection: "row",
    justifyContent: "center",
    alignItems: "center",
    borderRadius: 13,
    backgroundColor: colors.primary,
  },
  buttonSecondary: { backgroundColor: colors.panelAlt, borderWidth: 1, borderColor: colors.border },
  buttonDisabled: { opacity: 0.55 },
  buttonText: { color: colors.background, fontSize: 15, fontWeight: "900" },
  buttonSecondaryText: { color: colors.text },
  reportCard: {
    padding: 16,
    marginTop: 18,
    borderWidth: 1,
    borderColor: colors.border,
    borderRadius: 17,
    backgroundColor: colors.panel,
  },
  reportDanger: { borderColor: colors.dangerBorder, backgroundColor: colors.dangerSurface },
  reportEyebrow: { color: colors.mint, fontSize: 12, fontWeight: "900", letterSpacing: 1.2 },
  reportTitle: { color: colors.text, fontSize: 19, fontWeight: "800", marginTop: 7 },
  score: { color: colors.gold, fontSize: 27, fontWeight: "900", marginTop: 10 },
  scoreLabel: { color: colors.muted, fontSize: 13, fontWeight: "700", marginTop: 1, marginBottom: 8 },
  signal: { color: colors.text, fontSize: 13, lineHeight: 20, marginTop: 6 },
  reportScope: { color: colors.gold, fontSize: 13, fontWeight: "700", lineHeight: 19, marginTop: 13 },
  payeeBox: { padding: 11, marginTop: 10, borderRadius: 12, backgroundColor: colors.panelAlt },
  payeeText: { color: colors.text, fontSize: 13, lineHeight: 20 },
  cameraFrame: {
    height: 310,
    marginTop: 16,
    overflow: "hidden",
    borderRadius: 18,
    backgroundColor: colors.panelAlt,
  },
  paymentPreview: {
    width: "100%",
    height: 240,
    marginTop: 16,
    borderRadius: 13,
    backgroundColor: colors.panelAlt,
  },
  tabBar: {
    maxHeight: 74,
    borderTopWidth: 1,
    borderTopColor: colors.border,
    backgroundColor: colors.panel,
  },
  tabBarContent: {
    minHeight: 74,
    alignItems: "stretch",
    paddingHorizontal: 4,
    paddingBottom: 6,
  },
  tab: {
    minWidth: 82,
    minHeight: 66,
    paddingHorizontal: 7,
    paddingTop: 8,
    alignItems: "center",
    justifyContent: "center",
    gap: 3,
    borderRadius: 14,
  },
  tabActive: { backgroundColor: "#c8ff4d12" },
  tabIcon: { color: colors.mint, fontSize: 18, fontWeight: "800" },
  tabIconActive: { color: colors.primary },
  tabLabel: { color: colors.muted, fontSize: 12, fontWeight: "800" },
  tabLabelActive: { color: colors.primary },
  tabIndicator: { width: 19, height: 3, borderRadius: 2, backgroundColor: colors.mint },
  message: { padding: 12, borderRadius: 6, marginBottom: 8 },
  errorMessage: { backgroundColor: colors.dangerSurface, borderWidth: 1, borderColor: colors.dangerBorder },
  infoMessage: { backgroundColor: colors.infoSurface, borderWidth: 1, borderColor: colors.border },
  messageText: { color: colors.text, fontSize: 13, lineHeight: 19 },
  profileEmail: { color: colors.text, marginTop: 20, fontWeight: "700" },
  loadingCard: { alignItems: "center", gap: 8 },
  infoRow: {
    paddingVertical: 11,
    borderBottomWidth: 1,
    borderBottomColor: colors.border,
  },
  infoLabel: { color: colors.mint, fontSize: 13, fontWeight: "800" },
  infoValue: { color: colors.text, fontSize: 14, marginTop: 4 },
});
