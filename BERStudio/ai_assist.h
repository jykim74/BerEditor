/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#ifndef AI_ASSIST_H
#define AI_ASSIST_H

#include <QObject>
#include <QString>
#include <QPointer>
#include "js_bin.h"

class QNetworkAccessManager;
class QNetworkReply;
class QTimer;
class BerItem;

/* AI provider */
enum {
    AI_PROVIDER_ANTHROPIC = 0,      /* Claude API (api.anthropic.com) */
    AI_PROVIDER_OPENAI_COMPAT = 1   /* OpenAI compatible API (Ollama, LM Studio, vLLM ...) */
};

/* AI task */
enum {
    AI_TASK_EXPLAIN_NODE = 0,       /* Explain selected BER node */
    AI_TASK_DIAGNOSE_ERROR,         /* Diagnose error message */
    AI_TASK_ANALYZE_LOG,            /* Analyze selected log text */
    AI_TASK_TEST                    /* Connection test */
};

struct AIConfig
{
    int     provider;
    QString endpoint;           /* Base URL. ex) https://api.anthropic.com , http://localhost:11434 */
    QString model;
    QString apiKey;             /* Empty : use environment variable */
    QString language;           /* auto, ko, en, ja, zh_CN, de, es */
    int     maxTokens;
    int     timeoutSec;
    bool    showErrorButton;    /* Show 'Diagnose with AI' button in warning box */
};

class AIAssist : public QObject
{
    Q_OBJECT

public:
    explicit AIAssist( QObject *parent = nullptr );
    ~AIAssist();

    /* Configuration (QSettings group "AI") */
    static AIConfig loadConfig();
    static void saveConfig( const AIConfig& config );
    static bool isConfigured();
    static bool isConfigured( const AIConfig& config );
    static bool showErrorButton();

    static QString defaultEndpoint( int nProvider );
    static QString defaultModel( int nProvider );
    static QStringList presetModels( int nProvider );
    static QString effectiveApiKey( const AIConfig& config );
    static QString envKeyName( int nProvider );
    static QString answerLanguage( const AIConfig& config );
    static QString providerName( int nProvider );
    static QString requestUrl( const AIConfig& config );

    /* Prompt */
    static QString systemPrompt( int nTask, const AIConfig& config );
    static QString taskTitle( int nTask );

    /* Context builder (Values that may be secret are masked) */
    static QString buildNodeContext( BerItem *pItem, const BIN *pBER );
    static QString buildErrorContext( const QString& strMsg, const QString& strWhere );
    static QString buildLogContext( const QString& strSelected );

    /* Request */
    bool isBusy() const;
    void ask( int nTask, const QString& strUserText );
    void ask( int nTask, const QString& strUserText, const AIConfig& config );
    void cancel();

signals:
    void answered( const QString& strAnswer );
    void failed( const QString& strError );

private slots:
    void onReplyFinished();
    void onTimeout();

private:
    static bool isPrivateKeyLike( BerItem *pRoot, const BIN *pBER );
    static BerItem* rootItem( BerItem *pItem );
    static QString describeItem( BerItem *pItem, const BIN *pBER, bool bMask );
    static QString contextOID( BerItem *pItem, const BIN *pBER );

    QString parseAnswer( int nProvider, const QByteArray& data, QString& strError );

    QNetworkAccessManager   *nam_;
    QPointer<QNetworkReply> reply_;
    QTimer                  *timer_;
    int                     provider_;
    bool                    timed_out_;
    bool                    canceled_;
};

#endif // AI_ASSIST_H
