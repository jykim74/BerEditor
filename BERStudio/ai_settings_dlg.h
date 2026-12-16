/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#ifndef AI_SETTINGS_DLG_H
#define AI_SETTINGS_DLG_H

#include <QDialog>
#include "ai_assist.h"

class QComboBox;
class QLineEdit;
class QCheckBox;
class QSpinBox;
class QLabel;
class QPushButton;

class AISettingsDlg : public QDialog
{
    Q_OBJECT

public:
    explicit AISettingsDlg( QWidget *parent = nullptr );
    ~AISettingsDlg();

    AIConfig currentConfig() const;

private slots:
    void changeProvider( int index );
    void checkShowKey( bool bShow );
    void clickDefault();
    void clickTest();
    void clickOK();
    void testAnswered( const QString& strAnswer );
    void testFailed( const QString& strError );
    void updateKeyNote();

private:
    void setupUI();
    void loadValues();
    void setTestBusy( bool bBusy );

    QComboBox   *provider_combo_;
    QLineEdit   *endpoint_text_;
    QComboBox   *model_combo_;
    QLineEdit   *key_text_;
    QCheckBox   *show_key_check_;
    QLabel      *key_note_label_;
    QComboBox   *language_combo_;
    QSpinBox    *max_tokens_spin_;
    QSpinBox    *timeout_spin_;
    QCheckBox   *error_button_check_;
    QLabel      *test_label_;
    QPushButton *test_btn_;
    QPushButton *default_btn_;

    AIAssist    *assist_;
    int         last_provider_;
};

#endif // AI_SETTINGS_DLG_H
