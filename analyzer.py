"""
Enhanced APK Security Analyzer
Compatible with Python 3.10+ and Androguard 3.5.5
"""

import sys
from pathlib import Path
from typing import Dict, List, Tuple
from androguard.core.bytecodes.apk import APK


class APKAnalyzer:
    """Analyzes Android APK files for security risks based on permissions."""
    
    DANGEROUS_PERMISSIONS = {
        "android.permission.READ_CONTACTS": "Access to user contacts",
        "android.permission.WRITE_CONTACTS": "Modify contacts",
        "android.permission.GET_ACCOUNTS": "View configured accounts",
        "android.permission.READ_SMS": "Read SMS messages",
        "android.permission.SEND_SMS": "Send SMS messages",
        "android.permission.RECEIVE_SMS": "Receive SMS messages",
        "android.permission.READ_CALL_LOG": "Read call history",
        "android.permission.WRITE_CALL_LOG": "Modify call history",
        "android.permission.READ_EXTERNAL_STORAGE": "Read files from storage",
        "android.permission.WRITE_EXTERNAL_STORAGE": "Write/modify files",
        "android.permission.CAMERA": "Access camera",
        "android.permission.RECORD_AUDIO": "Record microphone audio",
        "android.permission.ACCESS_FINE_LOCATION": "Precise GPS location",
        "android.permission.ACCESS_COARSE_LOCATION": "Approximate location",
        "android.permission.CALL_PHONE": "Make phone calls",
        "android.permission.READ_PHONE_STATE": "Read phone state/IMEI",
        "android.permission.BODY_SENSORS": "Access body sensors",
        "android.permission.ACCESS_BACKGROUND_LOCATION": "Background location tracking",
        "android.permission.ANSWER_PHONE_CALLS": "Answer phone calls",
    }
    
    RISK_CATEGORIES = {
        "privacy": ["READ_CONTACTS", "GET_ACCOUNTS", "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION", "ACCESS_BACKGROUND_LOCATION"],
        "communication": ["READ_SMS", "SEND_SMS", "RECEIVE_SMS", "READ_CALL_LOG", "CALL_PHONE", "ANSWER_PHONE_CALLS"],
        "storage": ["READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE"],
        "sensors": ["CAMERA", "RECORD_AUDIO", "BODY_SENSORS"],
        "phone": ["READ_PHONE_STATE", "WRITE_CALL_LOG"]
    }

    def __init__(self, apk_path: str):
        """Initialize analyzer with APK path."""
        self.apk_path = Path(apk_path)
        self.apk = None
        self._validate_path()
    
    def _validate_path(self) -> None:
        """Validate APK file exists and has correct extension."""
        if not self.apk_path.exists():
            raise FileNotFoundError(f"❌ APK file not found: {self.apk_path}")
        
        if self.apk_path.suffix.lower() != '.apk':
            raise ValueError(f"❌ Invalid file type. Expected .apk, got {self.apk_path.suffix}")
    
    def load_apk(self) -> None:
        """Load and parse the APK file."""
        try:
            print(f"📂 Loading APK: {self.apk_path.name}")
            # Load without skip_analysis to get permissions, but handle resource errors
            self.apk = APK(str(self.apk_path))
            print("✅ APK loaded successfully\n")
        except Exception as e:
            # If normal loading fails, try with skip_analysis
            print(f"⚠️  Warning: {str(e)}")
            print("📂 Attempting alternative loading method...")
            try:
                self.apk = APK(str(self.apk_path), skip_analysis=True)
                print("✅ APK loaded successfully (limited mode)\n")
            except Exception as e2:
                raise RuntimeError(f"❌ Failed to load APK: {str(e2)}")
    
    def get_basic_info(self) -> Dict[str, str]:
        """Extract basic APK information."""
        try:
            app_name = self.apk.get_app_name()
        except:
            app_name = "Unable to extract (resource parsing issue)"
        
        try:
            version_name = self.apk.get_androidversion_name()
        except:
            version_name = "N/A"
        
        try:
            version_code = self.apk.get_androidversion_code()
        except:
            version_code = "N/A"
        
        try:
            min_sdk = self.apk.get_min_sdk_version()
        except:
            min_sdk = "N/A"
        
        try:
            target_sdk = self.apk.get_target_sdk_version()
        except:
            target_sdk = "N/A"
        
        return {
            "package": self.apk.get_package(),
            "app_name": app_name,
            "version_name": version_name,
            "version_code": version_code,
            "min_sdk": min_sdk,
            "target_sdk": target_sdk,
        }
    
    def analyze_permissions(self) -> Tuple[List[str], List[str], Dict[str, List[str]]]:
        """Analyze permissions and categorize them."""
        try:
            all_permissions = self.apk.get_permissions()
        except Exception as e:
            print(f"⚠️  Warning: Could not extract permissions normally: {e}")
            # Try alternative method - parse AndroidManifest.xml directly
            try:
                import xml.etree.ElementTree as ET
                manifest = self.apk.get_android_manifest_xml()
                all_permissions = []
                
                # Parse XML for uses-permission tags
                for elem in manifest.iter():
                    if elem.tag == 'uses-permission':
                        perm = elem.get('{http://schemas.android.com/apk/res/android}name')
                        if perm:
                            all_permissions.append(perm)
                
                print(f"✅ Extracted {len(all_permissions)} permissions via manifest parsing\n")
            except Exception as e2:
                print(f"❌ Failed to extract permissions: {e2}")
                all_permissions = []
        
        dangerous = []
        categories = {cat: [] for cat in self.RISK_CATEGORIES}
        
        for perm in all_permissions:
            if perm in self.DANGEROUS_PERMISSIONS:
                dangerous.append(perm)
                
                # Categorize permission
                perm_short = perm.split('.')[-1]
                for category, keywords in self.RISK_CATEGORIES.items():
                    if any(keyword in perm_short for keyword in keywords):
                        categories[category].append(perm)
        
        return all_permissions, dangerous, categories
    
    def calculate_risk_level(self, dangerous_count: int) -> Tuple[str, str, str]:
        """Calculate risk level based on dangerous permission count."""
        if dangerous_count == 0:
            return "LOW", "🔵", "green"
        elif 1 <= dangerous_count <= 3:
            return "MEDIUM", "🟡", "yellow"
        elif 4 <= dangerous_count <= 6:
            return "HIGH", "🟠", "orange"
        else:
            return "CRITICAL", "🔴", "red"
    
    def print_basic_info(self, info: Dict[str, str]) -> None:
        """Print basic APK information."""
        print("=" * 70)
        print("📦 APK INFORMATION".center(70))
        print("=" * 70)
        print(f"Package Name:    {info['package']}")
        print(f"App Name:        {info['app_name']}")
        print(f"Version:         {info['version_name']} (Code: {info['version_code']})")
        print(f"Min SDK:         {info['min_sdk']}")
        print(f"Target SDK:      {info['target_sdk']}")
        print("=" * 70)
    
    def print_permissions(self, all_perms: List[str], dangerous: List[str]) -> None:
        """Print permission analysis."""
        print(f"\n📋 PERMISSIONS ANALYSIS")
        print("-" * 70)
        print(f"Total Permissions: {len(all_perms)}")
        print(f"Dangerous Permissions: {len(dangerous)}\n")
        
        if all_perms:
            print("All Permissions Found:")
            for perm in all_perms:
                is_dangerous = "⚠️ " if perm in self.DANGEROUS_PERMISSIONS else "  "
                print(f"  {is_dangerous} {perm}")
            print()
        
        if dangerous:
            print("🔐 Dangerous Permissions Detected:")
            for perm in dangerous:
                desc = self.DANGEROUS_PERMISSIONS.get(perm, "Unknown risk")
                print(f"  ⚠️  {perm}")
                print(f"      → {desc}")
        else:
            if len(all_perms) > 0:
                print("✅ No dangerous permissions detected")
            else:
                print("⚠️  No permissions found in APK")
    
    def print_categories(self, categories: Dict[str, List[str]]) -> None:
        """Print categorized permissions."""
        print(f"\n📊 RISK CATEGORIES")
        print("-" * 70)
        
        for category, perms in categories.items():
            if perms:
                print(f"\n{category.upper()}:")
                for perm in perms:
                    print(f"  • {perm.split('.')[-1]}")
    
    def print_risk_assessment(self, risk_level: str, icon: str, dangerous_count: int) -> None:
        """Print detailed risk assessment."""
        print(f"\n🎯 RISK ASSESSMENT")
        print("=" * 70)
        print(f"Risk Level: {risk_level} {icon}\n")
        
        assessments = {
            "LOW": {
                "explanation": "No dangerous permissions requested. The app doesn't seek access to sensitive data or critical system functions.",
                "impact": "Minimal privacy/security concerns.",
                "recommendation": "✅ Safe to use from a permission standpoint."
            },
            "MEDIUM": {
                "explanation": "The app requests a few dangerous permissions involving sensitive data like location, storage, or contacts.",
                "impact": "These permissions can expose personal data if misused.",
                "recommendation": "⚠️  Ensure the app is from a trusted developer and verify necessity."
            },
            "HIGH": {
                "explanation": "Multiple dangerous permissions requested, increasing data misuse potential.",
                "impact": "Could enable tracking, microphone/camera access, or sensitive data exposure.",
                "recommendation": "⛔ Only install if absolutely necessary and from verified sources."
            },
            "CRITICAL": {
                "explanation": f"Very high number ({dangerous_count}) of dangerous permissions. Unusual unless app is extremely feature-rich.",
                "impact": "High potential for privacy invasion, data theft, or device function misuse.",
                "recommendation": "🚨 Avoid unless it's a verified app (WhatsApp, Instagram, etc.)."
            }
        }
        
        assessment = assessments[risk_level]
        print(f"Explanation:\n  {assessment['explanation']}\n")
        print(f"Impact:\n  {assessment['impact']}\n")
        print(f"Recommendation:\n  {assessment['recommendation']}")
        print("=" * 70)
    
    def analyze(self) -> None:
        """Perform complete APK analysis."""
        self.load_apk()
        
        # Get basic info
        info = self.get_basic_info()
        self.print_basic_info(info)
        
        # Analyze permissions
        all_perms, dangerous, categories = self.analyze_permissions()
        self.print_permissions(all_perms, dangerous)
        self.print_categories(categories)
        
        # Risk assessment
        risk_level, icon, _ = self.calculate_risk_level(len(dangerous))
        self.print_risk_assessment(risk_level, icon, len(dangerous))


def main():
    """Main entry point."""
    print("\n" + "=" * 70)
    print("🔍 APK SECURITY ANALYZER".center(70))
    print("=" * 70 + "\n")
    
    try:
        # Default to sample.apk in current directory
        if len(sys.argv) > 1:
            apk_path = sys.argv[1]
        else:
            # Check if sample.apk exists in current directory
            default_apk = Path("sample.apk")
            if default_apk.exists():
                print(f"📁 Found sample.apk in current directory")
                apk_path = "sample.apk"
            else:
                apk_path = input("📁 Enter APK file path (or press Enter for 'sample.apk'): ").strip().strip('"').strip("'")
                if not apk_path:
                    apk_path = "sample.apk"
        
        # Analyze
        analyzer = APKAnalyzer(apk_path)
        analyzer.analyze()
        
        print("\n✅ Analysis complete!\n")
        
    except KeyboardInterrupt:
        print("\n\n⚠️  Analysis cancelled by user.")
        sys.exit(0)
    except Exception as e:
        print(f"\n❌ Error: {str(e)}\n")
        sys.exit(1)


if __name__ == "__main__":
    main()