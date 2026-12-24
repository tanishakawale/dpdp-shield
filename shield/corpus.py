"""Deterministic fictional corpus for a small multilingual NER experiment.

Splits differ in templates AND values. This is still a synthetic narrow-domain
experiment; not representative of actual customer traffic.
"""
from random import Random

# Fictional combinations, not harvested personal data. Addresses are invented.
DATA = {
    "train": {
        "en": (["Asha Demo", "Neel Sample", "Mira Example", "Ravi Fiction", "Ira Test", "Dev Mock"],
               ["Flat 14 Sample Lane", "House 8 Mock Road", "Unit 5 Example Street", "Plot 18 Demo Nagar"],
               ["My name is {person}.", "Customer name: {person}; please help.", "Ship the package to {address}.",
                "My address is {address}.", "{person} lives at {address}.", "Please register {person} at {address}.",
                "Please update the account.", "The order is delayed.", "The meeting is at 3 PM."]),
        "hi": (["आशा डेमो", "नील नमूना", "मीरा उदाहरण", "रवि काल्पनिक", "इरा परीक्षण", "देव नकली"],
               ["मकान 14 नमूना गली", "फ्लैट 8 डेमो मार्ग", "प्लॉट 5 उदाहरण नगर", "घर 18 परीक्षण रोड"],
               ["मेरा नाम {person} है।", "ग्राहक का नाम {person} है।", "मेरा पता {address} है।",
                "पार्सल {address} पर भेजें।", "{person} का पता {address} है।", "कृपया {person} को {address} पर जोड़ें।",
                "कृपया ऑर्डर बदल दें।", "बैठक तीन बजे है।", "भुगतान हो गया है।"]),
        "mix": (["Kiran Demo", "Sana Sample", "Rey Example", "Aman Fiction", "Tina Test", "Om Mock"],
                ["Flat 11 Demo Gali", "House 7 Sample Nagar", "Plot 6 Mock Road", "Unit 3 Example Marg"],
                ["Mera naam {person} hai.", "Customer ka naam {person} hai.", "Mera address {address} hai.",
                 "Parcel {address} pe bhej do.", "{person} ka address {address} hai.", "Register karo {person} at {address}.",
                 "Bhai order update kar do.", "Payment ho gaya hai.", "Kal meeting hai."]),
    },
    "dev": {
        "en": (["Nora Fiction", "Jai Mock", "Tara Example"], ["Flat 92 Fiction Path", "Unit 44 Test Avenue"],
               ["Contact person: {person}.", "Delivery address: {address}.", "Update {person}; location {address}.", "Delivery pending."]),
        "hi": (["नूर काल्पनिक", "जय नकली", "तारा उदाहरण"], ["मकान 92 काल्पनिक पथ", "फ्लैट 44 परीक्षण मार्ग"],
               ["संपर्क व्यक्ति {person} है।", "डिलीवरी का पता {address} है।", "नाम {person}, पता {address}।", "डिलीवरी बाकी है।"]),
        "mix": (["Nia Fiction", "Sam Example", "Zoya Mock"], ["Flat 92 Fiction Marg", "Unit 44 Test Gali"],
                ["Contact person {person} hai.", "Delivery ka address {address} hai.", "Naam {person}, address {address}.", "Delivery pending hai."]),
    },
    "test": {
        "en": (["Leena Placeholder", "Kabir Imaginary", "Zara Sandbox"], ["Building 73 Sandbox Avenue", "Suite 29 Imaginary Lane"],
               ["The recipient is {person}.", "Send the documents to {address}, please.", "For {person}, change the delivery to {address}.",
                "Could you update my profile?", "Invoice number 8472 is overdue.", "Good morning!"]),
        "hi": (["लीना काल्पनिक", "कबीर कल्पित", "ज़ारा अभ्यास"], ["भवन 73 अभ्यास मार्ग", "कमरा 29 कल्पित गली"],
               ["प्राप्तकर्ता {person} हैं।", "दस्तावेज़ {address} पर पहुंचा दें।", "{person} के लिए डिलीवरी {address} पर बदलें।",
                "प्रोफाइल अपडेट करें।", "चालान 8472 बाकी है।", "सुप्रभात!"]),
        "mix": (["Leena Sandbox", "Kabir Placeholder", "Zara Imaginary"], ["Building 73 Sandbox Gali", "Suite 29 Imaginary Nagar"],
                ["Recipient {person} hain.", "Documents {address} par deliver karna.", "{person} ke liye delivery {address} pe change karo.",
                 "Profile update kar do.", "Invoice 8472 pending hai.", "Good morning bhai!"]),
    },
}

def corpus(split):
    rng = Random({"train": 42, "dev": 43, "test": 44}[split])
    records = []
    for lang, (persons, addresses, templates) in DATA[split].items():
        for template in templates:
            # Exhaustive combinations for two-entity examples; no duplicate rows.
            combinations = [(p,a) for p in persons if "{person}" in template
                            for a in (addresses if "{address}" in template else [None])]
            if "{person}" not in template:
                combinations = [(None,a) for a in (addresses if "{address}" in template else [None])]
            for p,a in combinations:
                text = template.format(person=p, address=a)
                entities = [(text.index(v),text.index(v)+len(v),tag)
                            for v,tag in ((p,"PERSON"),(a,"ADDRESS")) if v is not None]
                records.append((text,sorted(entities),lang))
    if split == "train":
        # Additional contexts and varied entity shapes; avoid memorizing a single
        # name suffix or one specific address format. Negative identifier-only
        # examples teach the model not to treat neighboring words as names.
        extras = {
            "en": (
                ["Aarav Temp", "Meera Novel", "Nisha Trial", "Sahil Practice", "Ishaan", "Anu", "Mridul Proof"],
                ["Building 26 Fiction Street", "Suite 19 Sample Avenue", "Room 55 Mock Lane", "Block 7 Demo Path"],
                ["Recipient name: {person}; thanks.", "Please contact {person} regarding the order.",
                 "The parcel goes to {address}.", "Delivery destination: {address}; confirm.",
                 "{person} requested a delivery at {address}.", "Profile holder is {person}.",
                 "Send an invoice to {address}.", "For the customer {person}, update the location to {address}."],
                ["PAN QWERT 1234 Z", "Mail demo [at] example [dot] test", "Email [EMAIL_1] and PAN [PAN_1]",
                 "Phone number 9876543210", "Pay via UPI", "The UID was updated", "Contact support for help.",
                 "Bank account details are missing.", "The recipient is unavailable.", "Delivery address unknown."]),
            "hi": (
                ["आरव अस्थायी", "मीरा अभ्यास", "निशा नमूना", "साहिल परीक्षण", "ईशान", "अनु", "मृदुल कल्पना"],
                ["भवन 26 नमूना मार्ग", "कमरा 19 डेमो गली", "ब्लॉक 55 काल्पनिक रोड", "मकान 7 अभ्यास पथ"],
                ["प्राप्तकर्ता का नाम {person} है।", "कृपया {person} से संपर्क करें।",
                 "सामान {address} पर भेजना है।", "डिलीवरी के लिए {address} सही है।",
                 "{person} के लिए नया पता {address} है।", "प्रोफाइल धारक {person} हैं।",
                 "रसीद {address} पर भेजें।", "ग्राहक {person} की जगह बदलकर {address} करें।"],
                ["पैन नंबर QWERT1234Z", "आधार नंबर २३४५६७८९०१२३", "ईमेल [EMAIL_1] है।", "खाता संख्या उपलब्ध नहीं है।",
                 "डिलीवरी नहीं हुई है।", "संपर्क नंबर बदलें।", "प्राप्तकर्ता उपलब्ध नहीं हैं।", "पता अभी उपलब्ध नहीं है।"]),
            "mix": (
                ["Aarav Trial", "Meera Practice", "Nisha Temp", "Sahil Novel", "Ishaan", "Anu", "Mridul Proof"],
                ["Building 26 Demo Gali", "Suite 19 Fiction Nagar", "Room 55 Sample Marg", "Block 7 Mock Road"],
                ["Recipient ka naam {person} hai.", "{person} se contact karna.", "Samaan {address} pe bhejna hai.",
                 "Delivery location {address} hai.", "{person} ke liye naya address {address} hai.",
                 "Profile holder {person} hain.", "Receipt {address} par bhej do.",
                 "Customer {person} ka location change karke {address} kar do."],
                ["Mera PAN QWERT1234Z hai", "Bhai email [EMAIL_1] hai", "Mobile number update karna.",
                 "UPI payment kar diya.", "Account number chahiye.", "Recipient available nahi hai.",
                 "Delivery address nahi pata.", "Order ka PAN update kar do."])
        }
        for lang,(persons,addresses,templates,negatives) in extras.items():
            for template in templates:
                for _ in range(14):
                    p=rng.choice(persons) if "{person}" in template else None
                    a=rng.choice(addresses) if "{address}" in template else None
                    text=template.format(person=p,address=a)
                    spans=sorted((text.index(v),text.index(v)+len(v),tag)
                                 for v,tag in ((p,"PERSON"),(a,"ADDRESS")) if v is not None)
                    row=(text,spans,lang)
                    if row not in records: records.append(row)
            records.extend((t,[],lang) for t in negatives)
    rng.shuffle(records)
    return records
