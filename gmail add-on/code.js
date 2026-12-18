const API_URL = "http://phishing-app-alb-1794999823.eu-north-1.elb.amazonaws.com/api/scan";

function onGmailMessageOpen(e) {
  const accessToken = e.gmail.accessToken;
  const messageId = e.gmail.messageId;
  GmailApp.setCurrentMessageAccessToken(accessToken);

  const message = GmailApp.getMessageById(messageId);
  const payload = {
    sender: message.getFrom(),
    subject: message.getSubject(),
    body: message.getPlainBody(),
    attachments: message.getAttachments().map(att => att.getName())
  };

  try {
    const response = UrlFetchApp.fetch(API_URL, {
      method: "post",
      contentType: "application/json",
      payload: JSON.stringify(payload),
      muteHttpExceptions: true
    });

    const statusCode = response.getResponseCode();
    const rawText = response.getContentText();

    if (statusCode >= 400) {
      return buildErrorCard("שגיאה בשרת הסריקה (HTTP " + statusCode + ")");
    }

    let data;
    try {
      data = JSON.parse(rawText);
    } catch (parseErr) {
      return buildErrorCard("השרת החזיר תשובה שאינה JSON תקין.");
    }

    return buildResultCard(data);
  } catch (err) {
    return buildErrorCard("לא ניתן להתחבר לשירות הסריקה: " + err.message);
  }
}

function getVerdictDisplay(verdict) {
  const normalized = String(verdict || "UNKNOWN").trim().toUpperCase();

  switch (normalized) {
    case "BENIGN":
      return "✅ תקין — לא זוהה פישינג (BENIGN)";
    case "SUSPICIOUS":
      return "🟡 חשוד — מומלץ לבדוק בזהירות (SUSPICIOUS)";
    case "PHISHING":
      return "🚨 פישינג — חשד גבוה מאוד (PHISHING)";
    default:
      return "ℹ️ סטטוס לא ידוע (" + normalized + ")";
  }
}

function buildResultCard(data) {
  const verdict = data.verdict || "UNKNOWN";
  const riskScore = data.risk_score ?? "N/A";
  const verdictText = getVerdictDisplay(verdict);

  const summarySection = CardService.newCardSection()
    .setHeader("סיכום בדיקה")
    .addWidget(
      CardService.newDecoratedText()
        .setTopLabel("סטטוס")
        .setText(verdictText)
        .setWrapText(true)
    )
    .addWidget(
      CardService.newDecoratedText()
        .setTopLabel("ציון סיכון (Risk Score)")
        .setText(String(riskScore))
    );

  const indicatorsSection = CardService.newCardSection()
    .setHeader("אינדיקטורים שזוהו");

  const indicators = Array.isArray(data.indicators) ? data.indicators : [];
  if (indicators.length === 0) {
    indicatorsSection.addWidget(
      CardService.newTextParagraph().setText("לא נמצאו אינדיקטורים חשודים.")
    );
  } else {
    indicators.forEach(ind => {
      indicatorsSection.addWidget(
        CardService.newDecoratedText()
          .setText("• " + String(ind))
          .setWrapText(true)
      );
    });
  }

  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle("Email Phishing Scanner"))
    .addSection(summarySection)
    .addSection(indicatorsSection)
    .build();
}

function buildErrorCard(errorMessage) {
  const section = CardService.newCardSection()
    .addWidget(CardService.newTextParagraph().setText(errorMessage));

  return CardService.newCardBuilder()
    .setHeader(CardService.newCardHeader().setTitle("Email Phishing Scanner"))
    .addSection(section)
    .build();
}