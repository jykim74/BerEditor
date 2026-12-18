#include "sign_verify_thread.h"
#include "mac_thread.h"
#include "ber_applet.h"
#include "settings_mgr.h"
#include "mainwindow.h"
#include "js_pki.h"
#include "common.h"
#include "gen_mac_dlg.h"

#include <QFileInfo>

extern int g_nVerbose;

SignVerifyThread::SignVerifyThread()
{
    sctx_ = NULL;
    is_verify_ = false;
}

SignVerifyThread::~SignVerifyThread()
{
    sctx_ = NULL;
    is_verify_ = false;
}

void SignVerifyThread::setSignCTX( void *pCTX )
{
    sctx_ = pCTX;
}

void SignVerifyThread::setVeify( bool bVerify )
{
    is_verify_ = bVerify;
}

void SignVerifyThread::setSrcFile( const QString strSrcFile )
{
    src_file_ = strSrcFile;
}

void SignVerifyThread::run()
{
    int ret = 0;
    int nRead = 0;
    int nPartSize = berApplet->settingsMgr()->fileReadSize();
    qint64 nReadSize = 0;
    qint64 nLeft = 0;
    qint64 nOffset = 0;

    BIN binPart = {0,0};
    QFileInfo fileInfo;
    fileInfo.setFile( src_file_ );

    qint64 fileSize = fileInfo.size();

    FILE *fp = fopen( src_file_.toLocal8Bit().toStdString().c_str(), "rb" );
    if( fp == NULL )
    {
        if( g_nVerbose ) fprintf( stderr, "failed to read file:%s\n", src_file_.toStdString().c_str());
        goto end;
    }

    nLeft = fileSize;

    while( nLeft > 0 )
    {
        if( nLeft < nPartSize )
            nPartSize = nLeft;

        nRead = JS_BIN_fileReadPartFP( fp, nOffset, nPartSize, &binPart );
        if( nRead <= 0 )
        {
            if( g_nVerbose ) fprintf( stderr, "failed to read file: %d\n", nRead );
            goto end;
        }

        if( is_verify_ == false )
        {
            ret = JS_PKI_signUpdate( sctx_, &binPart );
        }
        else
        {
            ret = JS_PKI_verifyUpdate( sctx_, &binPart );
        }

        if( ret != 0 )
        {
            if( g_nVerbose ) fprintf( stderr, "failed to update: %d\n", ret );
            break;
        }

        nReadSize += nRead;
        emit taskUpdate( nReadSize );

        nLeft -= nPartSize;
        nOffset += nRead;

        JS_BIN_reset( &binPart );
    }

end :
    if( fp ) fclose( fp );
    if( nReadSize == fileSize )
    {
        emit taskFinished();
    }

    JS_BIN_reset( &binPart );
}
