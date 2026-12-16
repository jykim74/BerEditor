/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#ifndef AI_DLG_H
#define AI_DLG_H

#include <QDialog>
#include <QElapsedTimer>

class AIAssist;
class QPlainTextEdit;
class QTextBrowser;
class QLabel;
class QPushButton;
class QTimer;

class AIDlg : public QDialog
{
    Q_OBJECT

public:
    explicit AIDlg( int nTask, const QString& strRequest, QWidget *parent = nullptr );
    ~AIDlg();

    /* Opens a non-modal window that deletes itself when closed */
    static AIDlg* openDlg( int nTask, const QString& strRequest, QWidget *parent = nullptr );

private slots:
    void clickSend();
    void clickStop();
    void clickSettings();
    void clickCopy();
    void onAnswered( const QString& strAnswer );
    void onFailed( const QString& strError );
    void updateElapsed();

private:
    void setupUI( const QString& strRequest );
    void updateTargetInfo();
    void setBusy( bool bBusy );

    int             task_;
    AIAssist        *assist_;
    QString         answer_;

    QLabel          *target_label_;
    QPlainTextEdit  *request_text_;
    QTextBrowser    *answer_browser_;
    QLabel          *status_label_;
    QPushButton     *send_btn_;
    QPushButton     *stop_btn_;
    QPushButton     *copy_btn_;
    QPushButton     *settings_btn_;
    QPushButton     *close_btn_;

    QTimer          *elapsed_timer_;
    QElapsedTimer   elapsed_;
};

#endif // AI_DLG_H
