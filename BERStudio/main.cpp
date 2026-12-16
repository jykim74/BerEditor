/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#include "mainwindow.h"
#include <QApplication>
#include <QFile>
#include <QFileInfo>
#include <QCommandLineParser>
#include <QCommandLineOption>
#include "ber_applet.h"
#include "i18n_helper.h"
#include "cert_info_dlg.h"
#include "crl_info_dlg.h"
#include "settings_mgr.h"
#include "js_gen.h"

#if defined(QT_DEBUG)
int g_nVerbose = 1;
#else
int g_nVerbose = 0;
#endif


int main(int argc, char *argv[])
{
    Q_INIT_RESOURCE(berstudio);



    QApplication app(argc, argv);

    QCoreApplication::setOrganizationName( JS_ORG_NAME );
    QCoreApplication::setOrganizationDomain( JS_ORG_DOMAIN );
    QCoreApplication::setApplicationName( JS_APP_NAME_BER_STUDIO );

    QGuiApplication::setWindowIcon(QIcon(":/images/logo/BERStudio_128.png"));

    QCommandLineParser parser;
    parser.setApplicationDescription( QCoreApplication::applicationName());
    parser.addHelpOption();
    parser.addPositionalArgument( "file", "The file to open" );
    parser.process(app);

    I18NHelper::getInstance()->init();

    BerApplet mApplet;
    mApplet.setCmd( argv[0] );
    berApplet = &mApplet;
    berApplet->start();

    static QFont font;

    QString strFont = berApplet->settingsMgr()->getFontFamily();
    font.setFamily( strFont );
    app.setFont(font);

    MainWindow *mw = berApplet->mainWindow();
    if( !parser.positionalArguments().isEmpty() )
    {
        mw->loadFile( parser.positionalArguments().first() );
        mw->show();
    }

    return app.exec();
}
