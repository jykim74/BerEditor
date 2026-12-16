/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#include <QPlainTextEdit>
#include <QTextBrowser>
#include <QLabel>
#include <QPushButton>
#include <QSplitter>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGuiApplication>
#include <QClipboard>
#include <QShortcut>
#include <QKeySequence>
#include <QTimer>
#include <QUrl>
#include <QFont>

#include "ai_dlg.h"
#include "ai_assist.h"
#include "ai_settings_dlg.h"

AIDlg::AIDlg( int nTask, const QString& strRequest, QWidget *parent ) : QDialog( parent )
{
    task_ = nTask;
    assist_ = new AIAssist( this );

    elapsed_timer_ = new QTimer( this );
    elapsed_timer_->setInterval( 1000 );

    setupUI( strRequest );
    updateTargetInfo();
    setBusy( false );

    connect( assist_, &AIAssist::answered, this, &AIDlg::onAnswered );
    connect( assist_, &AIAssist::failed, this, &AIDlg::onFailed );
    connect( elapsed_timer_, &QTimer::timeout, this, &AIDlg::updateElapsed );

    if( AIAssist::isConfigured() == false )
        status_label_->setText( tr( "AI is not set up yet. Click Settings to enter the API key or a local server." ) );
}

AIDlg::~AIDlg()
{
    /* Do not call slots of this dialog while it is being destroyed */
    assist_->disconnect( this );
    assist_->cancel();
}

AIDlg* AIDlg::openDlg( int nTask, const QString& strRequest, QWidget *parent )
{
    AIDlg *pDlg = new AIDlg( nTask, strRequest, parent );

    pDlg->setAttribute( Qt::WA_DeleteOnClose );
    pDlg->setModal( false );
    pDlg->show();
    pDlg->raise();
    pDlg->activateWindow();

    return pDlg;
}

void AIDlg::setupUI( const QString& strRequest )
{
    setWindowTitle( AIAssist::taskTitle( task_ ) );
    setWindowFlags( windowFlags() | Qt::WindowMaximizeButtonHint );
    resize( 760, 680 );

    target_label_ = new QLabel( this );
    target_label_->setWordWrap( true );

    /* Request (editable) */
    QWidget *requestWidget = new QWidget( this );
    QVBoxLayout *requestLayout = new QVBoxLayout( requestWidget );
    requestLayout->setContentsMargins( 0, 0, 0, 0 );

    QLabel *requestLabel = new QLabel( tr( "Text to send (you can edit it)" ), requestWidget );
    request_text_ = new QPlainTextEdit( requestWidget );
    request_text_->setPlainText( strRequest );
    request_text_->setLineWrapMode( QPlainTextEdit::NoWrap );

    QFont font( "Courier New" );
    font.setStyleHint( QFont::Monospace );
    request_text_->setFont( font );

    requestLayout->addWidget( requestLabel );
    requestLayout->addWidget( request_text_ );

    /* Answer */
    QWidget *answerWidget = new QWidget( this );
    QVBoxLayout *answerLayout = new QVBoxLayout( answerWidget );
    answerLayout->setContentsMargins( 0, 0, 0, 0 );

    QLabel *answerLabel = new QLabel( tr( "AI answer" ), answerWidget );
    answer_browser_ = new QTextBrowser( answerWidget );
    answer_browser_->setOpenExternalLinks( true );

    QLabel *disclaimLabel = new QLabel(
        tr( "AI answers can be wrong. Check important results against the standards." ), answerWidget );
    disclaimLabel->setStyleSheet( "color: gray;" );

    answerLayout->addWidget( answerLabel );
    answerLayout->addWidget( answer_browser_ );
    answerLayout->addWidget( disclaimLabel );

    QSplitter *splitter = new QSplitter( Qt::Vertical, this );
    splitter->addWidget( requestWidget );
    splitter->addWidget( answerWidget );
    splitter->setStretchFactor( 0, 2 );
    splitter->setStretchFactor( 1, 3 );

    status_label_ = new QLabel( this );
    status_label_->setWordWrap( true );

    /* Buttons */
    settings_btn_ = new QPushButton( tr( "Settings" ), this );
    copy_btn_ = new QPushButton( tr( "Copy answer" ), this );
    stop_btn_ = new QPushButton( tr( "Stop" ), this );
    send_btn_ = new QPushButton( tr( "Send" ), this );
    close_btn_ = new QPushButton( tr( "Close" ), this );

    send_btn_->setDefault( true );
    send_btn_->setToolTip( tr( "Send (Ctrl+Enter)" ) );

    QHBoxLayout *buttonLayout = new QHBoxLayout;
    buttonLayout->addWidget( settings_btn_ );
    buttonLayout->addWidget( copy_btn_ );
    buttonLayout->addStretch( 1 );
    buttonLayout->addWidget( stop_btn_ );
    buttonLayout->addWidget( send_btn_ );
    buttonLayout->addWidget( close_btn_ );

    QVBoxLayout *mainLayout = new QVBoxLayout( this );
    mainLayout->addWidget( target_label_ );
    mainLayout->addWidget( splitter, 1 );
    mainLayout->addWidget( status_label_ );
    mainLayout->addLayout( buttonLayout );

    connect( send_btn_, &QPushButton::clicked, this, &AIDlg::clickSend );
    connect( stop_btn_, &QPushButton::clicked, this, &AIDlg::clickStop );
    connect( settings_btn_, &QPushButton::clicked, this, &AIDlg::clickSettings );
    connect( copy_btn_, &QPushButton::clicked, this, &AIDlg::clickCopy );
    connect( close_btn_, &QPushButton::clicked, this, &QDialog::close );

    QShortcut *sendShortcut = new QShortcut( QKeySequence( Qt::CTRL | Qt::Key_Return ), this );
    connect( sendShortcut, &QShortcut::activated, this, &AIDlg::clickSend );
}

void AIDlg::updateTargetInfo()
{
    AIConfig config = AIAssist::loadConfig();
    QUrl url( AIAssist::requestUrl( config ) );
    QString strHost = url.host();

    if( strHost.isEmpty() ) strHost = tr( "(not set)" );

    target_label_->setText(
        tr( "When you press Send, the text below is sent to <b>%1</b> (%2, model %3). "
            "Values that may be secret have already been removed." )
            .arg( strHost.toHtmlEscaped() )
            .arg( AIAssist::providerName( config.provider ).toHtmlEscaped() )
            .arg( config.model.toHtmlEscaped() ) );
}

void AIDlg::setBusy( bool bBusy )
{
    send_btn_->setEnabled( !bBusy );
    stop_btn_->setEnabled( bBusy );
    settings_btn_->setEnabled( !bBusy );
    request_text_->setReadOnly( bBusy );
    copy_btn_->setEnabled( !bBusy && answer_.length() > 0 );

    if( bBusy )
    {
        elapsed_.start();
        elapsed_timer_->start();
        updateElapsed();
    }
    else
    {
        elapsed_timer_->stop();
    }
}

void AIDlg::updateElapsed()
{
    status_label_->setStyleSheet( QString() );
    status_label_->setText( tr( "Waiting for the answer... %1 sec" ).arg( elapsed_.elapsed() / 1000 ) );
}

void AIDlg::clickSend()
{
    if( assist_->isBusy() ) return;

    if( AIAssist::isConfigured() == false )
    {
        clickSettings();
        if( AIAssist::isConfigured() == false ) return;
    }

    QString strRequest = request_text_->toPlainText();
    if( strRequest.trimmed().isEmpty() )
    {
        status_label_->setText( tr( "There is nothing to send." ) );
        return;
    }

    answer_.clear();
    answer_browser_->clear();
    setBusy( true );

    assist_->ask( task_, strRequest );
}

void AIDlg::clickStop()
{
    assist_->cancel();
}

void AIDlg::clickSettings()
{
    AISettingsDlg settingsDlg( this );

    if( settingsDlg.exec() == QDialog::Accepted )
    {
        updateTargetInfo();
        status_label_->setStyleSheet( QString() );
        status_label_->setText( AIAssist::isConfigured() ? tr( "Settings saved." ) : tr( "AI is not set up yet." ) );
    }
}

void AIDlg::clickCopy()
{
    if( answer_.isEmpty() ) return;

    QClipboard *clipboard = QGuiApplication::clipboard();
    clipboard->setText( answer_ );
    status_label_->setText( tr( "The answer was copied to the clipboard." ) );
}

void AIDlg::onAnswered( const QString& strAnswer )
{
    qint64 nSec = elapsed_.elapsed() / 1000;

    answer_ = strAnswer;
    setBusy( false );

#if QT_VERSION >= QT_VERSION_CHECK(5, 14, 0)
    answer_browser_->setMarkdown( strAnswer );
#else
    answer_browser_->setPlainText( strAnswer );
#endif

    status_label_->setStyleSheet( "color: green;" );
    status_label_->setText( tr( "Done (%1 sec)" ).arg( nSec ) );
}

void AIDlg::onFailed( const QString& strError )
{
    setBusy( false );

    status_label_->setStyleSheet( "color: red;" );
    status_label_->setText( tr( "Failed: %1" ).arg( strError ) );
}
