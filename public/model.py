"""
PhishGuard AI - Phishing Website Detection Model
================================================

This Python script implements a complete ML-based phishing URL detection system.
It includes:
  - Feature extraction from URLs
  - Dataset generation and loading
  - Model training (Random Forest, Gradient Boosting, Logistic Regression)
  - Model evaluation with metrics and visualizations
  - Prediction on new URLs

Requirements:
  pip install scikit-learn pandas numpy matplotlib seaborn joblib

Usage:
  python model.py

Author: PhishGuard AI Team
"""

import re
import math
import warnings
import numpy as np
import pandas as pd
from collections import Counter
from urllib.parse import urlparse

# ML Libraries
from sklearn.model_selection import train_test_split, cross_val_score
from sklearn.ensemble import RandomForestClassifier, GradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score, precision_score, recall_score, f1_score,
    confusion_matrix, classification_report, roc_curve, auc
)
from sklearn.preprocessing import StandardScaler

# Optional: for saving/loading the model
try:
    import joblib
    HAS_JOBLIB = True
except ImportError:
    HAS_JOBLIB = False

# Optional: for visualizations
try:
    import matplotlib.pyplot as plt
    import seaborn as sns
    HAS_MATPLOTLIB = True
except ImportError:
    HAS_MATPLOTLIB = False

warnings.filterwarnings('ignore')

# ============================================================
# CONFIGURATION
# ============================================================

SUSPICIOUS_WORDS = [
    'login', 'signin', 'sign-in', 'log-in', 'verify', 'verification',
    'update', 'secure', 'account', 'banking', 'confirm', 'password',
    'credential', 'suspend', 'restrict', 'unlock', 'alert', 'urgent',
    'expire', 'paypal', 'apple', 'microsoft', 'google', 'amazon',
    'netflix', 'facebook', 'instagram', 'whatsapp', 'telegram',
    'wallet', 'crypto', 'bitcoin', 'reward', 'winner', 'prize',
    'free', 'gift', 'bonus', 'offer', 'click', 'immediately',
    'action-required', 'limited', 'security', 'authenticate',
    'ebay', 'dropbox', 'icloud', 'wellsfargo', 'chase', 'citi'
]

SUSPICIOUS_TLDS = [
    '.tk', '.ml', '.ga', '.cf', '.gq', '.xyz', '.top', '.club',
    '.work', '.date', '.racing', '.win', '.bid', '.stream',
    '.download', '.loan', '.men', '.click', '.link', '.buzz'
]

SHORTENED_DOMAINS = [
    'bit.ly', 'tinyurl.com', 'goo.gl', 't.co', 'ow.ly',
    'is.gd', 'buff.ly', 'rebrand.ly', 'bl.ink', 'short.io'
]


# ============================================================
# FEATURE EXTRACTION
# ============================================================

def calculate_entropy(s):
    """Calculate Shannon entropy of a string."""
    if not s:
        return 0
    freq = Counter(s)
    length = len(s)
    entropy = -sum((count / length) * math.log2(count / length)
                    for count in freq.values())
    return round(entropy, 4)


def extract_features(url):
    """
    Extract 13 features from a URL for phishing detection.

    Features:
        1. url_length         - Total length of the URL
        2. num_dots            - Number of dots in the URL
        3. num_hyphens         - Number of hyphens
        4. num_digits          - Number of digits
        5. num_special_chars   - Number of special characters
        6. has_https           - Whether URL uses HTTPS (1/0)
        7. has_ip_address      - Whether URL contains an IP address (1/0)
        8. suspicious_word_count - Count of suspicious keywords
        9. domain_length       - Length of the domain
        10. num_subdomains     - Number of subdomains
        11. has_suspicious_tld - Whether TLD is suspicious (1/0)
        12. domain_entropy     - Shannon entropy of domain name
        13. has_at_symbol      - Whether URL contains @ symbol (1/0)
    """
    try:
        # Ensure URL has a scheme
        if not re.match(r'^https?://', url, re.IGNORECASE):
            url_with_scheme = 'http://' + url
        else:
            url_with_scheme = url

        parsed = urlparse(url_with_scheme)
        domain = parsed.hostname or ''
        path = parsed.path or ''
    except Exception:
        domain = ''
        path = ''

    lower_url = url.lower()

    # Feature 1: URL Length
    url_length = len(url)

    # Feature 2: Number of dots
    num_dots = url.count('.')

    # Feature 3: Number of hyphens
    num_hyphens = url.count('-')

    # Feature 4: Number of digits
    num_digits = sum(c.isdigit() for c in url)

    # Feature 5: Special characters
    num_special_chars = len(re.findall(r'[^a-zA-Z0-9.\-/:?=&]', url))

    # Feature 6: HTTPS
    has_https = 1 if lower_url.startswith('https') else 0

    # Feature 7: IP Address
    has_ip_address = 1 if re.search(r'\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}', url) else 0

    # Feature 8: Suspicious words count
    suspicious_word_count = sum(1 for word in SUSPICIOUS_WORDS if word in lower_url)

    # Feature 9: Domain length
    domain_length = len(domain)

    # Feature 10: Number of subdomains
    num_subdomains = max(0, len(domain.split('.')) - 2) if domain else 0

    # Feature 11: Suspicious TLD
    has_suspicious_tld = 1 if any(lower_url.endswith(tld) for tld in SUSPICIOUS_TLDS) else 0

    # Feature 12: Domain entropy
    domain_entropy = calculate_entropy(domain)

    # Feature 13: @ symbol
    has_at_symbol = 1 if '@' in url else 0

    return {
        'url_length': url_length,
        'num_dots': num_dots,
        'num_hyphens': num_hyphens,
        'num_digits': num_digits,
        'num_special_chars': num_special_chars,
        'has_https': has_https,
        'has_ip_address': has_ip_address,
        'suspicious_word_count': suspicious_word_count,
        'domain_length': domain_length,
        'num_subdomains': num_subdomains,
        'has_suspicious_tld': has_suspicious_tld,
        'domain_entropy': domain_entropy,
        'has_at_symbol': has_at_symbol,
    }


# ============================================================
# DATASET
# ============================================================

def generate_dataset():
    """
    Generate a comprehensive dataset of URLs labeled as Safe (0) or Phishing (1).
    Contains 200 samples for training and evaluation.
    """

    safe_urls = [
        'https://www.google.com',
        'https://www.github.com',
        'https://www.stackoverflow.com',
        'https://www.amazon.com',
        'https://www.microsoft.com',
        'https://www.apple.com',
        'https://www.netflix.com',
        'https://www.linkedin.com',
        'https://www.youtube.com',
        'https://www.twitter.com',
        'https://www.facebook.com',
        'https://www.instagram.com',
        'https://www.reddit.com',
        'https://www.wikipedia.org',
        'https://www.bbc.co.uk',
        'https://www.nytimes.com',
        'https://www.cnn.com',
        'https://docs.python.org',
        'https://www.mozilla.org',
        'https://www.cloudflare.com',
        'https://www.digitalocean.com',
        'https://www.heroku.com',
        'https://www.stripe.com',
        'https://www.twitch.tv',
        'https://www.spotify.com',
        'https://www.dropbox.com',
        'https://www.slack.com',
        'https://www.zoom.us',
        'https://www.adobe.com',
        'https://www.salesforce.com',
        'https://www.oracle.com',
        'https://www.ibm.com',
        'https://www.intel.com',
        'https://www.nvidia.com',
        'https://www.tesla.com',
        'https://www.paypal.com',
        'https://www.ebay.com',
        'https://www.walmart.com',
        'https://www.target.com',
        'https://www.bestbuy.com',
        'https://www.homedepot.com',
        'https://www.costco.com',
        'https://www.airbnb.com',
        'https://www.booking.com',
        'https://www.expedia.com',
        'https://www.tripadvisor.com',
        'https://www.uber.com',
        'https://www.lyft.com',
        'https://www.doordash.com',
        'https://www.grubhub.com',
        'https://www.etsy.com',
        'https://www.pinterest.com',
        'https://www.tumblr.com',
        'https://www.quora.com',
        'https://www.medium.com',
        'https://www.wordpress.com',
        'https://www.wix.com',
        'https://www.squarespace.com',
        'https://www.godaddy.com',
        'https://www.namecheap.com',
        'https://www.github.io',
        'https://www.gitlab.com',
        'https://www.bitbucket.org',
        'https://www.jira.atlassian.com',
        'https://www.trello.com',
        'https://www.notion.so',
        'https://www.figma.com',
        'https://www.canva.com',
        'https://www.behance.net',
        'https://www.dribbble.com',
        'https://www.kaggle.com',
        'https://www.coursera.org',
        'https://www.udemy.com',
        'https://www.edx.org',
        'https://www.khanacademy.org',
        'https://www.duolingo.com',
        'https://www.grammarly.com',
        'https://www.wolframalpha.com',
        'https://www.mathway.com',
        'https://www.weather.com',
        'https://www.maps.google.com',
        'https://mail.google.com',
        'https://drive.google.com',
        'https://calendar.google.com',
        'https://translate.google.com',
        'https://news.ycombinator.com',
        'https://www.producthunt.com',
        'https://www.techcrunch.com',
        'https://www.theverge.com',
        'https://www.wired.com',
        'https://www.arstechnica.com',
        'https://www.mashable.com',
        'https://www.engadget.com',
        'https://www.cnet.com',
        'https://www.pcmag.com',
        'https://www.tomsguide.com',
        'https://www.healthline.com',
        'https://www.webmd.com',
        'https://www.mayoclinic.org',
        'https://www.nih.gov',
    ]

    phishing_urls = [
        'http://secure-paypal-login.xyz/verify',
        'http://192.168.1.1/login/update-account',
        'http://google-verify.security-check.tk/signin',
        'http://free-gift-winner-2024.ml/claim',
        'http://amaz0n-security.confirm-now.ga',
        'http://apple-id-verify.login-secure.cf/auth',
        'http://netflix-update.account-verify.gq',
        'http://microsoft-alert.urgent-action.xyz',
        'http://banking-login-secure.tk/wellsfargo',
        'http://facebook.com.verify.account.ml',
        'http://instagram-verify@login.ga/secure',
        'http://crypto-wallet-reward.xyz/claim-now',
        'http://10.0.0.1/paypal/login/verify',
        'http://secure-bank-login.confirm.tk/auth',
        'http://whatsapp-verify.account-update.ml',
        'http://amazon-order-confirm.login.ga/secure',
        'http://apple-icloud-unlock.verify.cf',
        'http://netflix-payment-update.secure.gq',
        'http://microsoft-365-alert.login.xyz',
        'http://google-drive-share.verify.tk',
        'http://paypal-dispute-resolution.ml/login',
        'http://chase-banking-secure.verify.ga',
        'http://wells-fargo-alert.login.cf',
        'http://citi-bank-verify.account.gq',
        'http://dropbox-share-document.login.xyz',
        'http://telegram-verify.secure-login.tk',
        'http://172.16.0.1/banking/secure/login',
        'http://ebay-won-auction.confirm.ml',
        'http://linkedin-job-offer.verify.ga',
        'http://twitter-verify-account.login.cf',
        'http://spotify-premium-free.claim.gq',
        'http://uber-ride-confirm.verify.xyz',
        'http://airbnb-booking-verify.login.tk',
        'http://reddit-gold-free.claim.ml',
        'http://discord-nitro-free.verify.ga',
        'http://steam-wallet-gift.claim.cf',
        'http://xbox-live-free.verify.gq',
        'http://playstation-plus-free.claim.xyz',
        'http://nintendo-eshop-gift.verify.tk',
        'http://tiktok-verify.secure-login.ml',
        'http://snapchat-account-restore.verify.ga',
        'http://yahoo-mail-verify.login-secure.cf',
        'http://outlook-security-alert.verify.gq',
        'http://zoom-meeting-invite.login.xyz',
        'http://slack-workspace-verify.login.tk',
        'http://aws-billing-alert.verify.ml',
        'http://azure-subscription-expire.login.ga',
        'http://shopify-store-suspend.verify.cf',
        'http://stripe-payment-failed.login.gq',
        'http://binance-wallet-verify.login.xyz',
        'http://coinbase-account-restricted.verify.tk',
        'http://kraken-security-alert.login.ml',
        'http://metamask-wallet-unlock.verify.ga',
        'http://opensea-nft-claim.login.cf',
        'http://rarible-reward-claim.verify.gq',
        'http://uniswap-airdrop-claim.login.xyz',
        'http://pancakeswap-bonus.verify.tk',
        'http://defi-yield-farm.claim.ml',
        'http://nft-free-mint.verify.ga',
        'http://192.168.0.1/admin/login/verify',
        'http://10.10.10.1/banking/confirm/account',
        'http://172.20.0.1/secure/paypal/login',
        'http://free-bitcoin-generator.claim.cf',
        'http://win-iphone-15-now.verify.gq',
        'http://amazon-prime-free-trial.login.xyz',
        'http://walmart-gift-card-winner.claim.tk',
        'http://target-survey-reward.verify.ml',
        'http://bestbuy-exclusive-offer.claim.ga',
        'http://costco-membership-reward.verify.cf',
        'http://homedepot-coupon-claim.login.gq',
        'http://fedex-package-tracking.verify.xyz',
        'http://ups-delivery-failed.login.tk',
        'http://usps-redelivery-schedule.verify.ml',
        'http://dhl-shipment-hold.login.ga',
        'http://irs-tax-refund-claim.verify.cf',
        'http://social-security-alert.login.gq',
        'http://medicare-benefit-update.verify.xyz',
        'http://student-loan-forgiveness.claim.tk',
        'http://scholarship-winner-claim.verify.ml',
        'http://lottery-winner-notification.claim.ga',
        'http://sweepstakes-prize-claim.verify.cf',
        'http://inheritance-claim-urgent.login.gq',
        'http://dating-profile-verify.login.xyz',
        'http://adult-friend-finder.verify.tk',
        'http://match-premium-free.claim.ml',
        'http://tinder-gold-free.verify.ga',
        'http://vpn-premium-lifetime.claim.cf',
        'http://antivirus-license-expired.verify.gq',
        'http://windows-defender-alert.login.xyz',
        'http://mac-cleaner-download.verify.tk',
        'http://flash-player-update.login.ml',
        'http://java-security-update.verify.ga',
        'http://chrome-extension-malware.login.cf',
        'http://firefox-addon-update.verify.gq',
        'http://office-365-license-expire.login.xyz',
        'http://adobe-creative-cloud-free.verify.tk',
        'http://photoshop-free-download.claim.ml',
        'http://autocad-license-verify.login.ga',
        'http://matlab-student-free.verify.cf',
        'http://github-copilot-free.claim.gq',
    ]

    data = []
    for url in safe_urls:
        features = extract_features(url)
        features['label'] = 0  # Safe
        features['url'] = url
        data.append(features)

    for url in phishing_urls:
        features = extract_features(url)
        features['label'] = 1  # Phishing
        features['url'] = url
        data.append(features)

    df = pd.DataFrame(data)
    return df


# ============================================================
# MODEL TRAINING & EVALUATION
# ============================================================

def train_and_evaluate():
    """Train multiple models and evaluate their performance."""

    print("=" * 60)
    print("  PhishGuard AI - Phishing Detection Model Training")
    print("=" * 60)

    # Generate dataset
    print("\n📊 Generating dataset...")
    df = generate_dataset()
    print(f"   Total samples: {len(df)}")
    print(f"   Safe URLs: {len(df[df['label'] == 0])}")
    print(f"   Phishing URLs: {len(df[df['label'] == 1])}")

    # Save dataset to CSV
    df.to_csv('phishing_dataset.csv', index=False)
    print("   ✅ Dataset saved to 'phishing_dataset.csv'")

    # Prepare features
    feature_columns = [
        'url_length', 'num_dots', 'num_hyphens', 'num_digits',
        'num_special_chars', 'has_https', 'has_ip_address',
        'suspicious_word_count', 'domain_length', 'num_subdomains',
        'has_suspicious_tld', 'domain_entropy', 'has_at_symbol'
    ]

    X = df[feature_columns].values
    y = df['label'].values

    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=42, stratify=y
    )

    # Scale features
    scaler = StandardScaler()
    X_train_scaled = scaler.fit_transform(X_train)
    X_test_scaled = scaler.transform(X_test)

    print(f"\n   Training set: {len(X_train)} samples")
    print(f"   Test set: {len(X_test)} samples")

    # Define models
    models = {
        'Random Forest': RandomForestClassifier(
            n_estimators=100, max_depth=10, random_state=42
        ),
        'Gradient Boosting': GradientBoostingClassifier(
            n_estimators=100, max_depth=5, learning_rate=0.1, random_state=42
        ),
        'Logistic Regression': LogisticRegression(
            max_iter=1000, random_state=42
        ),
    }

    results = {}

    for name, model in models.items():
        print(f"\n{'─' * 50}")
        print(f"🤖 Training: {name}")
        print(f"{'─' * 50}")

        # Use scaled features for Logistic Regression
        if name == 'Logistic Regression':
            model.fit(X_train_scaled, y_train)
            y_pred = model.predict(X_test_scaled)
            y_prob = model.predict_proba(X_test_scaled)[:, 1]
        else:
            model.fit(X_train, y_train)
            y_pred = model.predict(X_test)
            y_prob = model.predict_proba(X_test)[:, 1]

        # Metrics
        acc = accuracy_score(y_test, y_pred)
        prec = precision_score(y_test, y_pred, zero_division=0)
        rec = recall_score(y_test, y_pred, zero_division=0)
        f1 = f1_score(y_test, y_pred, zero_division=0)

        # Cross-validation
        if name == 'Logistic Regression':
            cv_scores = cross_val_score(model, X_train_scaled, y_train, cv=5)
        else:
            cv_scores = cross_val_score(model, X_train, y_train, cv=5)

        results[name] = {
            'accuracy': acc,
            'precision': prec,
            'recall': rec,
            'f1': f1,
            'cv_mean': cv_scores.mean(),
            'cv_std': cv_scores.std(),
            'y_pred': y_pred,
            'y_prob': y_prob,
            'model': model,
        }

        print(f"   Accuracy:  {acc:.4f}")
        print(f"   Precision: {prec:.4f}")
        print(f"   Recall:    {rec:.4f}")
        print(f"   F1 Score:  {f1:.4f}")
        print(f"   CV Score:  {cv_scores.mean():.4f} ± {cv_scores.std():.4f}")
        print(f"\n   Classification Report:")
        print(classification_report(y_test, y_pred,
                                     target_names=['Safe', 'Phishing']))

    # Select best model
    best_name = max(results, key=lambda k: results[k]['f1'])
    best_model = results[best_name]['model']

    print(f"\n{'=' * 60}")
    print(f"🏆 Best Model: {best_name}")
    print(f"   F1 Score: {results[best_name]['f1']:.4f}")
    print(f"{'=' * 60}")

    # Save best model
    if HAS_JOBLIB:
        joblib.dump(best_model, 'phishing_model.pkl')
        joblib.dump(scaler, 'scaler.pkl')
        print("\n   ✅ Model saved to 'phishing_model.pkl'")
        print("   ✅ Scaler saved to 'scaler.pkl'")

    # Feature Importance (for tree-based models)
    if best_name in ['Random Forest', 'Gradient Boosting']:
        importances = best_model.feature_importances_
        feature_imp = sorted(zip(feature_columns, importances),
                           key=lambda x: x[1], reverse=True)
        print("\n📊 Feature Importance:")
        for feat, imp in feature_imp:
            bar = '█' * int(imp * 50)
            print(f"   {feat:25s} {imp:.4f} {bar}")

    # Visualizations
    if HAS_MATPLOTLIB:
        create_visualizations(results, y_test, feature_columns,
                            best_model, best_name, df)

    return best_model, scaler, results


def create_visualizations(results, y_test, feature_columns,
                         best_model, best_name, df):
    """Create comprehensive visualizations."""

    print("\n📈 Generating visualizations...")

    fig, axes = plt.subplots(2, 3, figsize=(18, 12))
    fig.suptitle('PhishGuard AI - Model Analysis Dashboard',
                fontsize=16, fontweight='bold', y=1.02)

    # 1. Model Comparison
    ax1 = axes[0, 0]
    model_names = list(results.keys())
    metrics = ['accuracy', 'precision', 'recall', 'f1']
    x = np.arange(len(model_names))
    width = 0.2
    for i, metric in enumerate(metrics):
        values = [results[m][metric] for m in model_names]
        ax1.bar(x + i * width, values, width, label=metric.capitalize())
    ax1.set_xlabel('Models')
    ax1.set_ylabel('Score')
    ax1.set_title('Model Comparison')
    ax1.set_xticks(x + width * 1.5)
    ax1.set_xticklabels(model_names, rotation=15)
    ax1.legend()
    ax1.set_ylim(0, 1.1)

    # 2. Confusion Matrix
    ax2 = axes[0, 1]
    cm = confusion_matrix(y_test, results[best_name]['y_pred'])
    sns.heatmap(cm, annot=True, fmt='d', cmap='Blues', ax=ax2,
               xticklabels=['Safe', 'Phishing'],
               yticklabels=['Safe', 'Phishing'])
    ax2.set_title(f'Confusion Matrix ({best_name})')
    ax2.set_xlabel('Predicted')
    ax2.set_ylabel('Actual')

    # 3. ROC Curves
    ax3 = axes[0, 2]
    for name, res in results.items():
        fpr, tpr, _ = roc_curve(y_test, res['y_prob'])
        roc_auc = auc(fpr, tpr)
        ax3.plot(fpr, tpr, label=f'{name} (AUC={roc_auc:.3f})')
    ax3.plot([0, 1], [0, 1], 'k--', alpha=0.5)
    ax3.set_xlabel('False Positive Rate')
    ax3.set_ylabel('True Positive Rate')
    ax3.set_title('ROC Curves')
    ax3.legend(fontsize=8)

    # 4. Feature Importance
    ax4 = axes[1, 0]
    if best_name in ['Random Forest', 'Gradient Boosting']:
        importances = best_model.feature_importances_
        sorted_idx = np.argsort(importances)
        ax4.barh(range(len(sorted_idx)),
                importances[sorted_idx], color='steelblue')
        ax4.set_yticks(range(len(sorted_idx)))
        ax4.set_yticklabels([feature_columns[i] for i in sorted_idx],
                           fontsize=8)
        ax4.set_title('Feature Importance')
    else:
        ax4.text(0.5, 0.5, 'Feature importance\nnot available\nfor this model',
                ha='center', va='center', transform=ax4.transAxes)

    # 5. Label Distribution
    ax5 = axes[1, 1]
    labels = ['Safe', 'Phishing']
    counts = [len(df[df['label'] == 0]), len(df[df['label'] == 1])]
    colors = ['#22c55e', '#ef4444']
    ax5.pie(counts, labels=labels, colors=colors, autopct='%1.1f%%',
           startangle=90)
    ax5.set_title('Dataset Distribution')

    # 6. URL Length Distribution
    ax6 = axes[1, 2]
    safe_lengths = df[df['label'] == 0]['url_length']
    phish_lengths = df[df['label'] == 1]['url_length']
    ax6.hist(safe_lengths, bins=20, alpha=0.6, label='Safe', color='#22c55e')
    ax6.hist(phish_lengths, bins=20, alpha=0.6, label='Phishing', color='#ef4444')
    ax6.set_xlabel('URL Length')
    ax6.set_ylabel('Count')
    ax6.set_title('URL Length Distribution')
    ax6.legend()

    plt.tight_layout()
    plt.savefig('phishguard_analysis.png', dpi=150, bbox_inches='tight')
    print("   ✅ Visualizations saved to 'phishguard_analysis.png'")
    plt.show()


# ============================================================
# PREDICTION
# ============================================================

def predict_url(url, model=None, scaler=None):
    """
    Predict whether a URL is phishing or safe.

    Args:
        url: The URL to analyze
        model: Trained model (if None, trains a new one)
        scaler: Feature scaler (if None, creates a new one)

    Returns:
        dict with prediction results
    """
    if model is None:
        model, scaler, _ = train_and_evaluate()

    features = extract_features(url)
    feature_values = np.array([[
        features['url_length'],
        features['num_dots'],
        features['num_hyphens'],
        features['num_digits'],
        features['num_special_chars'],
        features['has_https'],
        features['has_ip_address'],
        features['suspicious_word_count'],
        features['domain_length'],
        features['num_subdomains'],
        features['has_suspicious_tld'],
        features['domain_entropy'],
        features['has_at_symbol'],
    ]])

    prediction = model.predict(feature_values)[0]
    probability = model.predict_proba(feature_values)[0]

    result = {
        'url': url,
        'prediction': 'Phishing' if prediction == 1 else 'Safe',
        'is_phishing': bool(prediction),
        'confidence': round(max(probability) * 100, 2),
        'phishing_probability': round(probability[1] * 100, 2),
        'safe_probability': round(probability[0] * 100, 2),
        'features': features,
    }

    return result


def interactive_mode(model, scaler):
    """Run the model in interactive mode for testing URLs."""

    print(f"\n{'=' * 60}")
    print("  🔍 PhishGuard AI - Interactive URL Scanner")
    print("  Type 'quit' to exit")
    print(f"{'=' * 60}")

    while True:
        url = input("\n🌐 Enter URL to scan: ").strip()
        if url.lower() in ['quit', 'exit', 'q']:
            print("\n👋 Goodbye! Stay safe online!")
            break

        if not url:
            print("   ⚠️ Please enter a valid URL")
            continue

        result = predict_url(url, model, scaler)

        if result['is_phishing']:
            print(f"\n   🚨 PHISHING DETECTED!")
            print(f"   ⚠️  This URL appears to be malicious!")
        else:
            print(f"\n   ✅ SAFE")
            print(f"   This URL appears to be legitimate.")

        print(f"\n   Prediction:  {result['prediction']}")
        print(f"   Confidence:  {result['confidence']}%")
        print(f"   Phishing %:  {result['phishing_probability']}%")
        print(f"   Safe %:      {result['safe_probability']}%")

        print(f"\n   📊 Extracted Features:")
        for key, value in result['features'].items():
            print(f"      {key:25s}: {value}")


# ============================================================
# MAIN ENTRY POINT
# ============================================================

if __name__ == '__main__':
    # Train and evaluate models
    best_model, scaler, results = train_and_evaluate()

    # Test with sample URLs
    print(f"\n{'=' * 60}")
    print("  🧪 Testing with Sample URLs")
    print(f"{'=' * 60}")

    test_urls = [
        'https://www.google.com',
        'http://secure-paypal-login.xyz/verify',
        'https://github.com/features',
        'http://192.168.1.1/login/update-account',
        'http://google-verify.security-check.tk/signin',
        'https://www.wikipedia.org',
        'http://free-gift-winner-2024.ml/claim',
        'https://docs.python.org/3/tutorial',
    ]

    for url in test_urls:
        result = predict_url(url, best_model, scaler)
        status = '🚨 PHISHING' if result['is_phishing'] else '✅ SAFE'
        print(f"   {status} ({result['confidence']:5.1f}%) | {url}")

    # Interactive mode
    print("\n")
    interactive_mode(best_model, scaler)
