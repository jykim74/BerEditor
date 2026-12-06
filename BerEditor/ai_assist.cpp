/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#include <QSettings>
#include <QNetworkAccessManager>
#include <QNetworkRequest>
#include <QNetworkReply>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonArray>
#include <QTimer>
#include <QUrl>
#include <QLocale>
#include <QSysInfo>
#include <QCoreApplication>
#include <QRegularExpression>
#include <string.h>

#include "ai_assist.h"
#include "ber_item.h"
#include "common.h"
#include "js_bin.h"
#include "js_ber.h"
#include "js_pki_tools.h"

/* QSettings keys */
static const char *kAIGroup = "AI";
static const char *kAIProvider = "provider";
static const char *kAIEndpoint = "endpoint";
static const char *kAIModel = "model";
static const char *kAIApiKey = "apiKey";
static const char *kAILanguage = "language";
static const char *kAIMaxTokens = "maxTokens";
static const char *kAITimeout = "timeoutSec";
static const char *kAIShowErrorButton = "showErrorButton";

/* Context limits */
static const int kMaxContextLen = 12000;     /* Max characters sent as context */
static const int kMaxChildren = 20;          /* Max child nodes listed */
static const int kMaxPlainBytes = 20;        /* Binary values up to this size are sent as hex */
static const int kMaxIntBytes = 8;           /* INTEGER up to this size is sent as value */
static const int kMaxStringLen = 200;        /* Max characters for string values */

static const char *kAnthropicVersion = "2023-06-01";

AIAssist::AIAssist( QObject *parent ) : QObject( parent )
{
    nam_ = new QNetworkAccessManager( this );
    timer_ = new QTimer( this );
    timer_->setSingleShot( true );
    provider_ = AI_PROVIDER_ANTHROPIC;
    timed_out_ = false;
    canceled_ = false;

    connect( timer_, &QTimer::timeout, this, &AIAssist::onTimeout );
}

AIAssist::~AIAssist()
{
    if( reply_ )
    {
        reply_->disconnect( this );
        reply_->abort();
        reply_->deleteLater();
    }
}

/*************************************************************************
 * Configuration
 *************************************************************************/

AIConfig AIAssist::loadConfig()
{
    AIConfig config;
    QSettings settings;

    settings.beginGroup( kAIGroup );
    config.provider = settings.value( kAIProvider, AI_PROVIDER_ANTHROPIC ).toInt();
    if( config.provider != AI_PROVIDER_ANTHROPIC && config.provider != AI_PROVIDER_OPENAI_COMPAT )
        config.provider = AI_PROVIDER_ANTHROPIC;

    config.endpoint = settings.value( kAIEndpoint, defaultEndpoint( config.provider ) ).toString();
    config.model = settings.value( kAIModel, defaultModel( config.provider ) ).toString();
    config.apiKey = settings.value( kAIApiKey, "" ).toString();
    config.language = settings.value( kAILanguage, "auto" ).toString();
    config.maxTokens = settings.value( kAIMaxTokens, 1500 ).toInt();
    config.timeoutSec = settings.value( kAITimeout, 120 ).toInt();
    config.showErrorButton = settings.value( kAIShowErrorButton, true ).toBool();
    settings.endGroup();

    if( config.maxTokens < 256 ) config.maxTokens = 256;
    if( config.timeoutSec < 10 ) config.timeoutSec = 10;

    return config;
}

void AIAssist::saveConfig( const AIConfig& config )
{
    QSettings settings;

    settings.beginGroup( kAIGroup );
    settings.setValue( kAIProvider, config.provider );
    settings.setValue( kAIEndpoint, config.endpoint.trimmed() );
    settings.setValue( kAIModel, config.model.trimmed() );

    if( config.apiKey.isEmpty() )
        settings.remove( kAIApiKey );
    else
        settings.setValue( kAIApiKey, config.apiKey.trimmed() );

    settings.setValue( kAILanguage, config.language );
    settings.setValue( kAIMaxTokens, config.maxTokens );
    settings.setValue( kAITimeout, config.timeoutSec );
    settings.setValue( kAIShowErrorButton, config.showErrorButton );
    settings.endGroup();
}

bool AIAssist::isConfigured()
{
    return isConfigured( loadConfig() );
}

bool AIAssist::isConfigured( const AIConfig& config )
{
    if( config.endpoint.trimmed().isEmpty() ) return false;
    if( config.model.trimmed().isEmpty() ) return false;

    /* Claude API always needs a key. Local servers usually do not */
    if( config.provider == AI_PROVIDER_ANTHROPIC && effectiveApiKey( config ).isEmpty() )
        return false;

    return true;
}

bool AIAssist::showErrorButton()
{
    AIConfig config = loadConfig();
    return ( config.showErrorButton && isConfigured( config ) );
}

QString AIAssist::defaultEndpoint( int nProvider )
{
    if( nProvider == AI_PROVIDER_OPENAI_COMPAT )
        return QString( "http://localhost:11434" );

    return QString( "https://api.anthropic.com" );
}

QString AIAssist::defaultModel( int nProvider )
{
    if( nProvider == AI_PROVIDER_OPENAI_COMPAT )
        return QString( "llama3.1" );

    return QString( "claude-sonnet-5-5" );
}

QStringList AIAssist::presetModels( int nProvider )
{
    QStringList listModels;

    if( nProvider == AI_PROVIDER_OPENAI_COMPAT )
    {
        listModels << "llama3.1" << "qwen2.5" << "gemma2" << "mistral";
    }
    else
    {
        listModels << "claude-sonnet-5-5" << "claude-haiku-5-5" << "claude-opus-5-5";
    }

    return listModels;
}

QString AIAssist::envKeyName( int nProvider )
{
    if( nProvider == AI_PROVIDER_OPENAI_COMPAT )
        return QString( "OPENAI_API_KEY" );

    return QString( "ANTHROPIC_API_KEY" );
}

QString AIAssist::effectiveApiKey( const AIConfig& config )
{
    QString strKey = config.apiKey.trimmed();
    if( strKey.length() > 0 ) return strKey;

    QByteArray envKey = qgetenv( envKeyName( config.provider ).toLatin1().constData() );
    return QString::fromLatin1( envKey ).trimmed();
}

QString AIAssist::answerLanguage( const AIConfig& config )
{
    const QString& strLang = config.language;

    if( strLang == "ko" ) return "Korean";
    if( strLang == "en" ) return "English";
    if( strLang == "ja" ) return "Japanese";
    if( strLang == "zh_CN" ) return "Simplified Chinese";
    if( strLang == "de" ) return "German";
    if( strLang == "es" ) return "Spanish";

    /* auto : follow system locale */
    QLocale locale = QLocale::system();
    if( locale.language() == QLocale::Chinese ) return "Simplified Chinese";

    QString strName = QLocale::languageToString( locale.language() );
    if( strName.isEmpty() || locale.language() == QLocale::C ) return "English";

    return strName;
}

QString AIAssist::providerName( int nProvider )
{
    if( nProvider == AI_PROVIDER_OPENAI_COMPAT )
        return tr( "OpenAI compatible (Ollama, LM Studio ...)" );

    return tr( "Claude API (Anthropic)" );
}

QString AIAssist::requestUrl( const AIConfig& config )
{
    QString strBase = config.endpoint.trimmed();
    while( strBase.endsWith( "/" ) ) strBase.chop( 1 );

    if( config.provider == AI_PROVIDER_OPENAI_COMPAT )
    {
        if( strBase.endsWith( "/chat/completions" ) ) return strBase;
        if( strBase.endsWith( "/v1" ) ) return strBase + "/chat/completions";
        return strBase + "/v1/chat/completions";
    }

    if( strBase.endsWith( "/v1/messages" ) ) return strBase;
    if( strBase.endsWith( "/v1" ) ) return strBase + "/messages";
    return strBase + "/v1/messages";
}

/*************************************************************************
 * Prompt
 *************************************************************************/

QString AIAssist::taskTitle( int nTask )
{
    switch( nTask )
    {
    case AI_TASK_EXPLAIN_NODE: return tr( "Explain node with AI" );
    case AI_TASK_DIAGNOSE_ERROR: return tr( "Diagnose error with AI" );
    case AI_TASK_ANALYZE_LOG: return tr( "Analyze log with AI" );
    case AI_TASK_TEST: return tr( "AI connection test" );
    }

    return tr( "AI Assistant" );
}

QString AIAssist::systemPrompt( int nTask, const AIConfig& config )
{
    QString strPrompt;
    QString strLang = answerLanguage( config );

    QString strCommon = QString(
        "Values shown as <... omitted> were removed on purpose to protect secrets. "
        "Never ask the user for private keys, secret keys, passwords or PINs. "
        "If you are not sure, say so instead of guessing. "
        "Be concise and use short headings and bullet points. "
        "Answer in %1." ).arg( strLang );

    if( nTask == AI_TASK_EXPLAIN_NODE )
    {
        strPrompt =
            "You are an expert in ASN.1, BER/DER encoding and PKI standards "
            "(X.509 and RFC 5280, PKCS #1/#7/#8/#10/#12, CMS RFC 5652, OCSP RFC 6960, "
            "TSP RFC 3161, CMP RFC 4210, CRMF RFC 4211, SCEP RFC 8894, EST RFC 7030, KMIP). "
            "The user is inspecting a BER encoded structure in BerEditor and selected one node. "
            "Explain:\n"
            "1. What kind of document this most likely is.\n"
            "2. What the selected node is: its ASN.1 field name and type in the relevant standard "
            "(cite the RFC and section when you know it).\n"
            "3. What its value means.\n"
            "4. Anything unusual, non-conformant or insecure "
            "(deprecated algorithms, short keys, wrong encoding, unexpected criticality).\n";
    }
    else if( nTask == AI_TASK_DIAGNOSE_ERROR )
    {
        strPrompt =
            "You are a support engineer for BerEditor, a desktop PKI and ASN.1 analysis tool "
            "built with Qt and OpenSSL. It works with certificates, CRLs, CSRs, CMS/PKCS #7, "
            "OCSP, TSP, CMP, SCEP, EST, ACME, KMIP and PKCS #11. "
            "The user got the error message below. Explain:\n"
            "1. The most likely causes, ordered by likelihood.\n"
            "2. How to check each cause in BerEditor or with common tools.\n"
            "3. How to fix it.\n"
            "If the message alone is not enough, say what extra information would help.\n";
    }
    else if( nTask == AI_TASK_ANALYZE_LOG )
    {
        strPrompt =
            "You are a PKI and ASN.1 expert helping a user of BerEditor, a desktop PKI analysis tool. "
            "The user selected part of the application log. "
            "Summarize what happened, point out errors or warnings and their likely causes, "
            "and suggest next steps.\n";
    }
    else
    {
        strPrompt = "This is a connection test. Reply with one short sentence that confirms you are working.\n";
    }

    return strPrompt + strCommon;
}

/*************************************************************************
 * Context builder
 *************************************************************************/

/* Mask long hex or base64 runs that may hold key material */
static QString maskSecrets( const QString& strText )
{
    QString strRes = strText;

    QRegularExpression reHex( "[0-9A-Fa-f]{64,}" );
    QRegularExpressionMatch match = reHex.match( strRes );
    while( match.hasMatch() )
    {
        QString strRep = QString( "<hex %1 bytes omitted>" ).arg( match.capturedLength() / 2 );
        strRes.replace( match.capturedStart(), match.capturedLength(), strRep );
        match = reHex.match( strRes, match.capturedStart() + strRep.length() );
    }

    QRegularExpression reB64( "[A-Za-z0-9+/]{100,}={0,2}" );
    match = reB64.match( strRes );
    while( match.hasMatch() )
    {
        QString strRep = QString( "<base64 %1 chars omitted>" ).arg( match.capturedLength() );
        strRes.replace( match.capturedStart(), match.capturedLength(), strRep );
        match = reB64.match( strRes, match.capturedStart() + strRep.length() );
    }

    return strRes;
}

static QString environmentInfo()
{
    QString strInfo;

    strInfo += QString( "Application: %1 %2\n" )
                   .arg( QCoreApplication::applicationName() )
                   .arg( QCoreApplication::applicationVersion() );
    strInfo += QString( "OS: %1\n" ).arg( QSysInfo::prettyProductName() );
    strInfo += QString( "Qt: %1\n" ).arg( qVersion() );

    return strInfo;
}

static bool isPrintableText( const BIN *pBin )
{
    if( pBin == NULL || pBin->nLen <= 0 ) return false;

    for( int i = 0; i < pBin->nLen; i++ )
    {
        unsigned char ch = pBin->pVal[i];
        if( ch < 0x20 || ch > 0x7E ) return false;
    }

    return true;
}

static QString truncateText( const QString& strText, int nMax )
{
    if( strText.length() <= nMax ) return strText;
    return strText.left( nMax ) + QString( "...(%1 chars total)" ).arg( strText.length() );
}

BerItem* AIAssist::rootItem( BerItem *pItem )
{
    BerItem *pRoot = pItem;

    while( pRoot && pRoot->parent() )
        pRoot = (BerItem *)pRoot->parent();

    return pRoot;
}

/*
 * Private key like document:
 *   PKCS#8 PrivateKeyInfo  SEQUENCE { INTEGER 0|1, ... }
 *   RSAPrivateKey          SEQUENCE { INTEGER 0|1, INTEGER n, ... }
 *   ECPrivateKey           SEQUENCE { INTEGER 1, OCTET STRING, ... }
 *   PFX                    SEQUENCE { INTEGER 3, ContentInfo, ... }
 * Certificates, CSRs, CRLs and CMS start with SEQUENCE or OID, so they are not matched.
 */
bool AIAssist::isPrivateKeyLike( BerItem *pRoot, const BIN *pBER )
{
    if( pRoot == NULL || pBER == NULL ) return false;
    if( pRoot->rowCount() < 1 ) return false;

    BerItem *pFirst = (BerItem *)pRoot->child( 0 );
    if( pFirst == NULL ) return false;

    BYTE cTag = pFirst->GetHeader()[0];
    if( cTag != JS_INTEGER ) return false;

    BIN binVal = {0,0};
    pFirst->getValueBin( pBER, &binVal );

    bool bRes = false;
    if( binVal.nLen == 1 && ( binVal.pVal[0] == 0x00 || binVal.pVal[0] == 0x01 || binVal.pVal[0] == 0x03 ) )
        bRes = true;

    JS_BIN_reset( &binVal );
    return bRes;
}

QString AIAssist::describeItem( BerItem *pItem, const BIN *pBER, bool bMask )
{
    if( pItem == NULL ) return QString( "(none)" );

    BYTE cTag = pItem->GetHeader()[0];
    int nClass = cTag & 0xC0;
    bool bConstructed = ( cTag & 0x20 ) ? true : false;
    int nNum = cTag & 0x1F;
    int nLen = pItem->GetLength();

    QString strType;
    if( nClass == 0x00 )
        strType = pItem->GetTagString();
    else
        strType = QString( "%1 [%2]" ).arg( pItem->GetClassString() ).arg( nNum );

    if( bConstructed )
    {
        return QString( "%1 (constructed, %2 children, %3 bytes)" )
            .arg( strType ).arg( pItem->rowCount() ).arg( nLen );
    }

    QString strValue;
    BIN binVal = {0,0};
    pItem->getValueBin( pBER, &binVal );

    if( nClass != 0x00 )
    {
        /* Context or application specific primitive (keyIdentifier, dNSName, URI ...) */
        if( bMask )
            strValue = QString( "<%1 bytes, value omitted>" ).arg( binVal.nLen );
        else if( isPrintableText( &binVal ) )
            strValue = QString( "\"%1\"" ).arg( truncateText( QString::fromLatin1( (char *)binVal.pVal, binVal.nLen ), kMaxStringLen ) );
        else if( binVal.nLen <= kMaxPlainBytes )
            strValue = QString( "hex %1" ).arg( getHexString( binVal.pVal, binVal.nLen ) );
        else
            strValue = QString( "<%1 bytes, value omitted>" ).arg( binVal.nLen );
    }
    else if( nNum == JS_OID )
    {
        QString strOID = pItem->GetValueString( pBER );
        const char *pSN = JS_PKI_getSNFromOID( strOID.toStdString().c_str() );

        if( pSN && strlen( pSN ) > 0 )
            strValue = QString( "%1 (%2)" ).arg( strOID ).arg( pSN );
        else
            strValue = strOID;
    }
    else if( nNum == JS_INTEGER || nNum == JS_ENUMERATED )
    {
        int nBytes = binVal.nLen;
        if( nBytes > 1 && binVal.pVal[0] == 0x00 ) nBytes--;

        if( binVal.nLen <= kMaxIntBytes && ( bMask == false || binVal.nLen <= 1 ) )
            strValue = pItem->GetValueString( pBER );
        else
            strValue = QString( "<%1-bit integer, value omitted>" ).arg( nBytes * 8 );
    }
    else if( nNum == JS_BOOLEAN || nNum == JS_NULLTAG )
    {
        strValue = pItem->GetValueString( pBER );
    }
    else if( nNum == JS_OCTETSTRING || nNum == JS_BITSTRING )
    {
        if( pItem->hasChildren() )
            strValue = QString( "<encapsulates %1 child nodes, %2 bytes>" ).arg( pItem->rowCount() ).arg( binVal.nLen );
        else if( bMask == false && binVal.nLen <= kMaxPlainBytes )
            strValue = QString( "hex %1" ).arg( getHexString( binVal.pVal, binVal.nLen ) );
        else
            strValue = QString( "<%1 bytes, value omitted>" ).arg( binVal.nLen );
    }
    else if( nNum == JS_UTCTIME || nNum == JS_GENERALIZEDTIME )
    {
        strValue = pItem->GetValueString( pBER );
    }
    else if( nNum == JS_UTF8STRING || nNum == JS_PRINTABLESTRING || nNum == JS_IA5STRING
             || nNum == JS_T61STRING || nNum == JS_VISIBLESTRING || nNum == JS_BMPSTRING
             || nNum == JS_NUMERICSTRING || nNum == JS_UNIVERSALSTRING || nNum == JS_GENERALSTRING )
    {
        if( bMask )
            strValue = QString( "<%1 bytes, value omitted>" ).arg( binVal.nLen );
        else
            strValue = QString( "\"%1\"" ).arg( truncateText( pItem->GetValueString( pBER ), kMaxStringLen ) );
    }
    else
    {
        if( bMask == false && binVal.nLen <= kMaxPlainBytes )
            strValue = QString( "hex %1" ).arg( getHexString( binVal.pVal, binVal.nLen ) );
        else
            strValue = QString( "<%1 bytes, value omitted>" ).arg( binVal.nLen );
    }

    JS_BIN_reset( &binVal );

    return QString( "%1 = %2" ).arg( strType ).arg( strValue );
}

/* OID found among the first children of a constructed node. ex) extnID, algorithm */
QString AIAssist::contextOID( BerItem *pItem, const BIN *pBER )
{
    if( pItem == NULL ) return QString();

    int nCount = qMin( pItem->rowCount(), 3 );

    for( int i = 0; i < nCount; i++ )
    {
        BerItem *pChild = (BerItem *)pItem->child( i );
        if( pChild == NULL ) continue;

        if( pChild->GetHeader()[0] == JS_OID )
            return describeItem( pChild, pBER, false );
    }

    return QString();
}

QString AIAssist::buildNodeContext( BerItem *pItem, const BIN *pBER )
{
    if( pItem == NULL || pBER == NULL ) return QString();

    BerItem *pRoot = rootItem( pItem );
    bool bMask = isPrivateKeyLike( pRoot, pBER );
    QString strText;

    strText += "Task: Explain the selected node of a BER encoded document.\n";
    strText += QString( "Document size: %1 bytes\n" ).arg( pBER->nLen );

    if( bMask )
        strText += "Note: The document looks like a private key or PFX. All key values are omitted.\n";

    /* Selected node */
    strText += "\n[Selected node]\n";
    strText += QString( "Node: %1\n" ).arg( describeItem( pItem, pBER, bMask ) );
    strText += QString( "Depth: %1\n" ).arg( pItem->GetLevel() );
    strText += QString( "Offset: 0x%1\n" ).arg( QString( "%1" ).arg( pItem->GetOffset(), 8, 16, QLatin1Char( '0' ) ).toUpper() );
    strText += QString( "Header: %1\n" ).arg( getHexString( pItem->GetHeader(), pItem->GetHeaderSize() ) );
    strText += QString( "Length: %1%2\n" ).arg( pItem->GetLength() ).arg( pItem->GetIndefinite() ? " (indefinite)" : "" );

    /* Path from root */
    QList<BerItem *> listPath;
    BerItem *pCur = (BerItem *)pItem->parent();
    while( pCur )
    {
        listPath.prepend( pCur );
        pCur = (BerItem *)pCur->parent();
    }

    strText += "\n[Path from root]\n";
    for( int i = 0; i < listPath.size(); i++ )
    {
        BerItem *pPath = listPath.at( i );
        QString strLine = QString( "%1- %2" ).arg( QString( i * 2, QLatin1Char( ' ' ) ) ).arg( describeItem( pPath, pBER, bMask ) );

        QString strOID = contextOID( pPath, pBER );
        if( strOID.length() > 0 ) strLine += QString( "  { first OID: %1 }" ).arg( strOID );

        strText += strLine + "\n";
    }
    strText += QString( "%1- %2  <== selected\n" ).arg( QString( listPath.size() * 2, QLatin1Char( ' ' ) ) )
                   .arg( describeItem( pItem, pBER, bMask ) );

    /* Siblings */
    QStandardItem *pParent = pItem->parent();
    if( pParent )
    {
        int nRow = pItem->row();

        if( nRow > 0 )
            strText += QString( "\nPrevious sibling: %1\n" )
                           .arg( describeItem( (BerItem *)pParent->child( nRow - 1 ), pBER, bMask ) );

        if( nRow + 1 < pParent->rowCount() )
            strText += QString( "Next sibling: %1\n" )
                           .arg( describeItem( (BerItem *)pParent->child( nRow + 1 ), pBER, bMask ) );
    }

    /* Children */
    if( pItem->rowCount() > 0 )
    {
        int nCount = pItem->rowCount();
        strText += QString( "\n[Children: %1]\n" ).arg( nCount );

        for( int i = 0; i < nCount && i < kMaxChildren; i++ )
            strText += QString( "- %1\n" ).arg( describeItem( (BerItem *)pItem->child( i ), pBER, bMask ) );

        if( nCount > kMaxChildren )
            strText += QString( "- ... %1 more\n" ).arg( nCount - kMaxChildren );
    }

    if( strText.length() > kMaxContextLen )
        strText = strText.left( kMaxContextLen ) + "\n...(truncated)\n";

    return strText;
}

QString AIAssist::buildErrorContext( const QString& strMsg, const QString& strWhere )
{
    QString strText;

    strText += "Task: Diagnose the error below.\n\n";
    if( strWhere.length() > 0 ) strText += QString( "Where: %1\n" ).arg( strWhere );
    strText += environmentInfo();
    strText += "\n[Error message]\n";
    strText += truncateText( maskSecrets( strMsg ), kMaxContextLen );
    strText += "\n\n[Additional description by user]\n";
    strText += "(Describe what you were doing, if you like)\n";

    return strText;
}

QString AIAssist::buildLogContext( const QString& strSelected )
{
    QString strText;

    strText += "Task: Analyze the selected log lines.\n\n";
    strText += environmentInfo();
    strText += "\n[Log]\n";
    strText += truncateText( maskSecrets( strSelected ), kMaxContextLen );
    strText += "\n";

    return strText;
}

/*************************************************************************
 * Request
 *************************************************************************/

bool AIAssist::isBusy() const
{
    return ( reply_ != nullptr );
}

void AIAssist::ask( int nTask, const QString& strUserText )
{
    ask( nTask, strUserText, loadConfig() );
}

void AIAssist::ask( int nTask, const QString& strUserText, const AIConfig& config )
{
    if( isBusy() )
    {
        emit failed( tr( "A request is already in progress." ) );
        return;
    }

    if( strUserText.trimmed().isEmpty() )
    {
        emit failed( tr( "There is nothing to send." ) );
        return;
    }

    QString strKey = effectiveApiKey( config );
    QUrl url( requestUrl( config ) );

    if( url.isValid() == false || url.host().isEmpty() )
    {
        emit failed( tr( "Invalid endpoint: %1" ).arg( config.endpoint ) );
        return;
    }

    if( config.provider == AI_PROVIDER_ANTHROPIC && strKey.isEmpty() )
    {
        emit failed( tr( "API key is not set. Set it in AI settings or in the %1 environment variable." )
                         .arg( envKeyName( config.provider ) ) );
        return;
    }

    /* Do not send an API key over plain HTTP except to this computer */
    QString strHost = url.host().toLower();
    bool bLocal = ( strHost == "localhost" || strHost == "127.0.0.1" || strHost == "::1" );
    if( strKey.length() > 0 && url.scheme().toLower() != "https" && bLocal == false )
    {
        emit failed( tr( "Refusing to send the API key over unencrypted HTTP. Use an https endpoint." ) );
        return;
    }

    QNetworkRequest request( url );
    request.setHeader( QNetworkRequest::ContentTypeHeader, "application/json" );

    QJsonObject jBody;
    QJsonArray jMessages;
    QJsonObject jUser;

    jUser["role"] = "user";
    jUser["content"] = strUserText;

    jBody["model"] = config.model.trimmed();
    jBody["max_tokens"] = config.maxTokens;

    if( config.provider == AI_PROVIDER_ANTHROPIC )
    {
        request.setRawHeader( "x-api-key", strKey.toUtf8() );
        request.setRawHeader( "anthropic-version", kAnthropicVersion );

        jBody["system"] = systemPrompt( nTask, config );
        jMessages.append( jUser );
    }
    else
    {
        if( strKey.length() > 0 )
            request.setRawHeader( "Authorization", QString( "Bearer %1" ).arg( strKey ).toUtf8() );

        QJsonObject jSystem;
        jSystem["role"] = "system";
        jSystem["content"] = systemPrompt( nTask, config );

        jMessages.append( jSystem );
        jMessages.append( jUser );
        jBody["stream"] = false;
    }

    jBody["messages"] = jMessages;

    provider_ = config.provider;
    timed_out_ = false;
    canceled_ = false;

    reply_ = nam_->post( request, QJsonDocument( jBody ).toJson( QJsonDocument::Compact ) );
    connect( reply_.data(), &QNetworkReply::finished, this, &AIAssist::onReplyFinished );

    timer_->start( config.timeoutSec * 1000 );
}

void AIAssist::cancel()
{
    if( reply_ == nullptr ) return;

    canceled_ = true;
    timer_->stop();
    reply_->abort();
}

void AIAssist::onTimeout()
{
    if( reply_ == nullptr ) return;

    timed_out_ = true;
    reply_->abort();
}

void AIAssist::onReplyFinished()
{
    QNetworkReply *pReply = qobject_cast<QNetworkReply *>( sender() );
    if( pReply == nullptr ) return;

    timer_->stop();

    QByteArray data = pReply->readAll();
    int nStatus = pReply->attribute( QNetworkRequest::HttpStatusCodeAttribute ).toInt();
    QNetworkReply::NetworkError nError = pReply->error();
    QString strNetError = pReply->errorString();

    pReply->deleteLater();
    reply_ = nullptr;

    if( canceled_ )
    {
        emit failed( tr( "The request was canceled." ) );
        return;
    }

    if( timed_out_ )
    {
        emit failed( tr( "The request timed out." ) );
        return;
    }

    QString strError;
    QString strAnswer = parseAnswer( provider_, data, strError );

    if( nStatus >= 200 && nStatus < 300 && strAnswer.length() > 0 )
    {
        emit answered( strAnswer );
        return;
    }

    if( strError.isEmpty() )
    {
        if( nError != QNetworkReply::NoError )
            strError = strNetError;
        else
            strError = tr( "The response has no answer." );
    }

    if( nStatus > 0 )
        emit failed( QString( "HTTP %1: %2" ).arg( nStatus ).arg( strError ) );
    else
        emit failed( strError );
}

QString AIAssist::parseAnswer( int nProvider, const QByteArray& data, QString& strError )
{
    QString strAnswer;

    QJsonParseError jErr;
    QJsonDocument jDoc = QJsonDocument::fromJson( data, &jErr );

    if( jErr.error != QJsonParseError::NoError || jDoc.isObject() == false )
    {
        if( data.length() > 0 )
            strError = QString::fromUtf8( data.left( 500 ) );

        return QString();
    }

    QJsonObject jObj = jDoc.object();

    /* Error object : both providers use { "error": { "message": ... } } */
    if( jObj.contains( "error" ) )
    {
        QJsonValue jError = jObj.value( "error" );

        if( jError.isObject() )
            strError = jError.toObject().value( "message" ).toString();
        else
            strError = jError.toString();
    }

    if( nProvider == AI_PROVIDER_ANTHROPIC )
    {
        /* { "content": [ { "type": "text", "text": "..." } ], "stop_reason": ... } */
        QJsonArray jContent = jObj.value( "content" ).toArray();

        for( int i = 0; i < jContent.size(); i++ )
        {
            QJsonObject jBlock = jContent.at( i ).toObject();
            if( jBlock.value( "type" ).toString() == "text" )
                strAnswer += jBlock.value( "text" ).toString();
        }

        if( jObj.value( "stop_reason" ).toString() == "max_tokens" && strAnswer.length() > 0 )
            strAnswer += "\n\n" + tr( "(The answer was cut off. Increase Max tokens in AI settings.)" );
    }
    else
    {
        /* { "choices": [ { "message": { "content": "..." }, "finish_reason": ... } ] } */
        QJsonArray jChoices = jObj.value( "choices" ).toArray();

        if( jChoices.size() > 0 )
        {
            QJsonObject jChoice = jChoices.at( 0 ).toObject();
            strAnswer = jChoice.value( "message" ).toObject().value( "content" ).toString();

            if( jChoice.value( "finish_reason" ).toString() == "length" && strAnswer.length() > 0 )
                strAnswer += "\n\n" + tr( "(The answer was cut off. Increase Max tokens in AI settings.)" );
        }
    }

    return strAnswer;
}
