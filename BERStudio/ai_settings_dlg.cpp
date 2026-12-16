/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#include <QComboBox>
#include <QLineEdit>
#include <QCheckBox>
#include <QSpinBox>
#include <QLabel>
#include <QPushButton>
#include <QFormLayout>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QGroupBox>
#include <QDialogButtonBox>
#include <QUrl>

#include "ai_settings_dlg.h"

AISettingsDlg::AISettingsDlg( QWidget *parent ) : QDialog( parent )
{
    assist_ = new AIAssist( this );
    last_provider_ = AI_PROVIDER_ANTHROPIC;

    setupUI();
    loadValues();

    connect( assist_, &AIAssist::answered, this, &AISettingsDlg::testAnswered );
    connect( assist_, &AIAssist::failed, this, &AISettingsDlg::testFailed );
}

AISettingsDlg::~AISettingsDlg()
{
    assist_->disconnect( this );
    assist_->cancel();
}

void AISettingsDlg::setupUI()
{
    setWindowTitle( tr( "AI Settings" ) );
    setMinimumWidth( 520 );

    /* Connection */
    QGroupBox *connGroup = new QGroupBox( tr( "Connection" ), this );
    QFormLayout *connLayout = new QFormLayout( connGroup );

    provider_combo_ = new QComboBox( connGroup );
    provider_combo_->addItem( AIAssist::providerName( AI_PROVIDER_ANTHROPIC ), AI_PROVIDER_ANTHROPIC );
    provider_combo_->addItem( AIAssist::providerName( AI_PROVIDER_OPENAI_COMPAT ), AI_PROVIDER_OPENAI_COMPAT );
    connLayout->addRow( tr( "Provider" ), provider_combo_ );

    endpoint_text_ = new QLineEdit( connGroup );
    endpoint_text_->setPlaceholderText( "https://api.anthropic.com" );
    connLayout->addRow( tr( "Endpoint" ), endpoint_text_ );

    model_combo_ = new QComboBox( connGroup );
    model_combo_->setEditable( true );
    connLayout->addRow( tr( "Model" ), model_combo_ );

    QWidget *keyWidget = new QWidget( connGroup );
    QHBoxLayout *keyLayout = new QHBoxLayout( keyWidget );
    keyLayout->setContentsMargins( 0, 0, 0, 0 );
    key_text_ = new QLineEdit( keyWidget );
    key_text_->setEchoMode( QLineEdit::Password );
    show_key_check_ = new QCheckBox( tr( "Show" ), keyWidget );
    keyLayout->addWidget( key_text_ );
    keyLayout->addWidget( show_key_check_ );
    connLayout->addRow( tr( "API key" ), keyWidget );

    key_note_label_ = new QLabel( connGroup );
    key_note_label_->setWordWrap( true );
    key_note_label_->setStyleSheet( "color: gray;" );
    connLayout->addRow( QString(), key_note_label_ );

    /* Answer */
    QGroupBox *answerGroup = new QGroupBox( tr( "Answer" ), this );
    QFormLayout *answerLayout = new QFormLayout( answerGroup );

    language_combo_ = new QComboBox( answerGroup );
    language_combo_->addItem( tr( "Automatic (system language)" ), "auto" );
    language_combo_->addItem( QString::fromUtf8( "한국어" ), "ko" );
    language_combo_->addItem( "English", "en" );
    language_combo_->addItem( QString::fromUtf8( "日本語" ), "ja" );
    language_combo_->addItem( QString::fromUtf8( "简体中文" ), "zh_CN" );
    language_combo_->addItem( "Deutsch", "de" );
    language_combo_->addItem( QString::fromUtf8( "Español" ), "es" );
    answerLayout->addRow( tr( "Answer language" ), language_combo_ );

    max_tokens_spin_ = new QSpinBox( answerGroup );
    max_tokens_spin_->setRange( 256, 16000 );
    max_tokens_spin_->setSingleStep( 256 );
    answerLayout->addRow( tr( "Max tokens" ), max_tokens_spin_ );

    timeout_spin_ = new QSpinBox( answerGroup );
    timeout_spin_->setRange( 10, 600 );
    timeout_spin_->setSuffix( tr( " sec" ) );
    answerLayout->addRow( tr( "Timeout" ), timeout_spin_ );

    error_button_check_ = new QCheckBox( tr( "Show 'Diagnose with AI' button in error messages" ), answerGroup );
    answerLayout->addRow( QString(), error_button_check_ );

    /* Privacy note */
    QLabel *privacyLabel = new QLabel( this );
    privacyLabel->setWordWrap( true );
    privacyLabel->setText(
        tr( "Nothing is sent until you press Send in the AI window, and you can edit the text before sending. "
            "Private key values, long binary values and long hex or base64 strings are removed automatically. "
            "With a local server (Ollama, LM Studio) no data leaves this computer." ) );

    /* Test */
    QWidget *testWidget = new QWidget( this );
    QHBoxLayout *testLayout = new QHBoxLayout( testWidget );
    testLayout->setContentsMargins( 0, 0, 0, 0 );
    test_btn_ = new QPushButton( tr( "Test connection" ), testWidget );
    default_btn_ = new QPushButton( tr( "Default values" ), testWidget );
    test_label_ = new QLabel( testWidget );
    test_label_->setWordWrap( true );
    testLayout->addWidget( test_btn_ );
    testLayout->addWidget( default_btn_ );
    testLayout->addWidget( test_label_, 1 );

    QDialogButtonBox *buttonBox = new QDialogButtonBox( QDialogButtonBox::Ok | QDialogButtonBox::Cancel, this );

    QVBoxLayout *mainLayout = new QVBoxLayout( this );
    mainLayout->addWidget( connGroup );
    mainLayout->addWidget( answerGroup );
    mainLayout->addWidget( privacyLabel );
    mainLayout->addWidget( testWidget );
    mainLayout->addWidget( buttonBox );

    connect( provider_combo_, SIGNAL(currentIndexChanged(int)), this, SLOT(changeProvider(int)));
    connect( show_key_check_, &QCheckBox::toggled, this, &AISettingsDlg::checkShowKey );
    connect( key_text_, &QLineEdit::textChanged, this, &AISettingsDlg::updateKeyNote );
    connect( endpoint_text_, &QLineEdit::textChanged, this, &AISettingsDlg::updateKeyNote );
    connect( test_btn_, &QPushButton::clicked, this, &AISettingsDlg::clickTest );
    connect( default_btn_, &QPushButton::clicked, this, &AISettingsDlg::clickDefault );
    connect( buttonBox, &QDialogButtonBox::accepted, this, &AISettingsDlg::clickOK );
    connect( buttonBox, &QDialogButtonBox::rejected, this, &QDialog::reject );
}

void AISettingsDlg::loadValues()
{
    AIConfig config = AIAssist::loadConfig();

    provider_combo_->blockSignals( true );
    provider_combo_->setCurrentIndex( provider_combo_->findData( config.provider ) );
    provider_combo_->blockSignals( false );
    last_provider_ = config.provider;

    model_combo_->clear();
    model_combo_->addItems( AIAssist::presetModels( config.provider ) );
    model_combo_->setEditText( config.model );

    endpoint_text_->setText( config.endpoint );
    key_text_->setText( config.apiKey );

    int nLang = language_combo_->findData( config.language );
    language_combo_->setCurrentIndex( nLang < 0 ? 0 : nLang );

    max_tokens_spin_->setValue( config.maxTokens );
    timeout_spin_->setValue( config.timeoutSec );
    error_button_check_->setChecked( config.showErrorButton );

    updateKeyNote();
}

AIConfig AISettingsDlg::currentConfig() const
{
    AIConfig config;

    config.provider = provider_combo_->currentData().toInt();
    config.endpoint = endpoint_text_->text().trimmed();
    config.model = model_combo_->currentText().trimmed();
    config.apiKey = key_text_->text().trimmed();
    config.language = language_combo_->currentData().toString();
    config.maxTokens = max_tokens_spin_->value();
    config.timeoutSec = timeout_spin_->value();
    config.showErrorButton = error_button_check_->isChecked();

    return config;
}

void AISettingsDlg::changeProvider( int index )
{
    int nProvider = provider_combo_->itemData( index ).toInt();

    /* Replace endpoint and model only when they still hold the previous provider defaults */
    if( endpoint_text_->text().trimmed().isEmpty()
        || endpoint_text_->text().trimmed() == AIAssist::defaultEndpoint( last_provider_ ) )
        endpoint_text_->setText( AIAssist::defaultEndpoint( nProvider ) );

    QString strModel = model_combo_->currentText().trimmed();
    bool bPresetModel = strModel.isEmpty() || AIAssist::presetModels( last_provider_ ).contains( strModel );

    model_combo_->clear();
    model_combo_->addItems( AIAssist::presetModels( nProvider ) );
    model_combo_->setEditText( bPresetModel ? AIAssist::defaultModel( nProvider ) : strModel );

    endpoint_text_->setPlaceholderText( AIAssist::defaultEndpoint( nProvider ) );
    last_provider_ = nProvider;

    updateKeyNote();
}

void AISettingsDlg::checkShowKey( bool bShow )
{
    key_text_->setEchoMode( bShow ? QLineEdit::Normal : QLineEdit::Password );
}

void AISettingsDlg::updateKeyNote()
{
    AIConfig config = currentConfig();
    QString strEnv = AIAssist::envKeyName( config.provider );
    QString strNote;

    if( config.apiKey.isEmpty() )
    {
        if( AIAssist::effectiveApiKey( config ).length() > 0 )
            strNote = tr( "The key in the %1 environment variable is used." ).arg( strEnv );
        else if( config.provider == AI_PROVIDER_ANTHROPIC )
            strNote = tr( "Enter an API key or set the %1 environment variable." ).arg( strEnv );
        else
            strNote = tr( "Local servers usually do not need a key." );
    }
    else
    {
        strNote = tr( "The key is saved in the application settings without encryption. "
                      "Using the %1 environment variable is safer." ).arg( strEnv );
    }

    QUrl url( config.endpoint );
    QString strHost = url.host().toLower();
    bool bLocal = ( strHost == "localhost" || strHost == "127.0.0.1" || strHost == "::1" );

    if( url.scheme().toLower() == "http" && bLocal == false )
        strNote += "\n" + tr( "Warning: the endpoint is not encrypted (http). Use https for remote servers." );

    key_note_label_->setText( strNote );
}

void AISettingsDlg::clickDefault()
{
    int nProvider = provider_combo_->currentData().toInt();

    endpoint_text_->setText( AIAssist::defaultEndpoint( nProvider ) );
    model_combo_->setEditText( AIAssist::defaultModel( nProvider ) );
    language_combo_->setCurrentIndex( 0 );
    max_tokens_spin_->setValue( 1500 );
    timeout_spin_->setValue( 120 );
    error_button_check_->setChecked( true );
}

void AISettingsDlg::setTestBusy( bool bBusy )
{
    test_btn_->setEnabled( !bBusy );
    if( bBusy ) test_label_->setText( tr( "Testing..." ) );
}

void AISettingsDlg::clickTest()
{
    AIConfig config = currentConfig();

    if( AIAssist::isConfigured( config ) == false )
    {
        test_label_->setStyleSheet( "color: red;" );
        test_label_->setText( tr( "Enter the endpoint, model and API key first." ) );
        return;
    }

    test_label_->setStyleSheet( QString() );
    setTestBusy( true );
    assist_->ask( AI_TASK_TEST, "Hello", config );
}

void AISettingsDlg::testAnswered( const QString& strAnswer )
{
    setTestBusy( false );
    test_label_->setStyleSheet( "color: green;" );
    test_label_->setText( tr( "Connected: %1" ).arg( strAnswer.trimmed().left( 80 ) ) );
}

void AISettingsDlg::testFailed( const QString& strError )
{
    setTestBusy( false );
    test_label_->setStyleSheet( "color: red;" );
    test_label_->setText( tr( "Failed: %1" ).arg( strError.left( 200 ) ) );
}

void AISettingsDlg::clickOK()
{
    AIConfig config = currentConfig();

    if( config.endpoint.isEmpty() ) config.endpoint = AIAssist::defaultEndpoint( config.provider );
    if( config.model.isEmpty() ) config.model = AIAssist::defaultModel( config.provider );

    assist_->disconnect( this );
    assist_->cancel();
    AIAssist::saveConfig( config );
    accept();
}
