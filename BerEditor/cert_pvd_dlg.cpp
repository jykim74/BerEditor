/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#include <QMenu>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QMimeData>
#include <QDir>
#include <QFileInfo>

#include "cert_pvd_dlg.h"
#include "js_pki.h"
#include "js_pki_pvd.h"
#include "js_pki_x509.h"
#include "js_pki_tools.h"
#include "js_util.h"
#include "js_error.h"
#include "common.h"

#include "ber_applet.h"
#include "mainwindow.h"
#include "cert_info_dlg.h"
#include "crl_info_dlg.h"
#include "ocsp_rsp_dlg.h"
#include "settings_mgr.h"
#include "cert_man_dlg.h"
#include "cert_id_dlg.h"

const QString kTypeTCert = "TrustCert";
const QString kTypeUCert = "UntrustCert";
const QString kTypeCert = "Certificate";
const QString kTypeCRL = "CRL";
const QString kTypeOCSP = "OCSP";

const QStringList kParamList = { "Policy", "Purpose", "Name", "Depth", "AuthLevel", "HostName", "Email", "IP" };

static const QString _getTypeString( int nType )
{
    switch (nType) {
    case PVD_TRUST : return kTypeTCert;
    case PVD_UNTRUST : return kTypeUCert;
    case PVD_CERT : return kTypeCert;
    case PVD_CRL: return kTypeCRL;
    case PVD_OCSP :return kTypeOCSP;
    default:
        break;
    }

    return "";
}

CertPVDDlg::CertPVDDlg(QWidget *parent) :
    QDialog(parent)
{
    setupUi(this);
    setAcceptDrops( true );
    initUI();

    memset( &target_, 0x00, sizeof(BIN));

    connect( mPathTable, SIGNAL(customContextMenuRequested(QPoint)), this, SLOT( slotPathMenu(QPoint)));
    connect( mParamTable, SIGNAL(customContextMenuRequested(QPoint)), this, SLOT( slotParamMenu(QPoint)));
    connect( mPathTree, SIGNAL(customContextMenuRequested(QPoint)), this, SLOT(slotPathTreeMenu(QPoint)));

    connect( mPathTable, SIGNAL(itemDoubleClicked(QTableWidgetItem*)), this, SLOT(viewData()));
    connect( mPathTree, SIGNAL(itemDoubleClicked(QTreeWidgetItem*,int)), this, SLOT(viewTreeData()));

    connect( mParamCombo, SIGNAL(currentIndexChanged(int)), this, SLOT(changeParamCombo()));

    connect( mTrustFindBtn, SIGNAL(clicked()), this, SLOT(clickTrustFind()));
    connect( mUntrustFindBtn, SIGNAL(clicked()), this, SLOT(clickUntrustFind()));
    connect( mCRLFindBtn, SIGNAL(clicked()), this, SLOT(clickCRLFind()));

    connect( mUseTrustListCheck, SIGNAL(clicked()), this, SLOT(checkUseTrustList()));
    connect( mTrustListBtn, SIGNAL(clicked()), this, SLOT(clickTrustList()));

    connect( mTargetFindBtn, SIGNAL(clicked()), this, SLOT(clickTargetFind()));
    connect( mPolicyCheckBtn, SIGNAL(clicked()), this, SLOT(clickPolicyCheck()));
    connect( mPathValidationBtn, SIGNAL(clicked()), this, SLOT(clickPathValidation()));
    connect( mTrustInfoBtn, SIGNAL(clicked()), this, SLOT(clickTrustInfo()));
    connect( mUntrustInfoBtn, SIGNAL(clicked()), this, SLOT(clickUntrustInfo()));
    connect( mCRLInfoBtn, SIGNAL(clicked()), this, SLOT(clickCRLInfo()));
    connect( mTargetInfoBtn, SIGNAL(clicked()), this, SLOT(clickTargetInfo()));
    connect( mTrustAddBtn, SIGNAL(clicked()), this, SLOT(clickTrustAdd()));
    connect( mUntrustAddBtn, SIGNAL(clicked()), this, SLOT(clickUntrustAdd()));
    connect( mCRLAddBtn, SIGNAL(clicked()), this, SLOT(clickCRLAdd()));

    connect( mListClearBtn, SIGNAL(clicked()), this, SLOT(clickListClear()));
    connect( mPathClearBtn, SIGNAL(clicked()), this, SLOT(clickPathClear()));
    connect( mMakePathBtn, SIGNAL(clicked()), this, SLOT(clickMakePath()));
    connect( mCloseBtn, SIGNAL(clicked()), this, SLOT(close()));
    connect( mVerifyCRLBtn, SIGNAL(clicked()), this, SLOT(clickVerifyCRL()));
    connect( mVerifyCertBtn, SIGNAL(clicked()), this, SLOT(clickVerifyCert()));

    connect( mATTimeCheck, SIGNAL(clicked()), this, SLOT(checkATTime()));
    connect( mParamAddBtn, SIGNAL(clicked()), this, SLOT(clickParamAdd()));
    connect( mParamListClearBtn, SIGNAL(clicked()), this, SLOT(clickParamListClear()));

    connect( mTrustDecodeBtn, SIGNAL(clicked()), this, SLOT(clickTrustDecode()));
    connect( mUntrustDecodeBtn, SIGNAL(clicked()), this, SLOT(clickUntrustDecode()));
    connect( mCRLDecodeBtn, SIGNAL(clicked()), this, SLOT(clickCRLDecode()));
    connect( mTargetDecodeBtn, SIGNAL(clicked()), this, SLOT(clickTargetDecode()));
    connect( mTargetListBtn, SIGNAL(clicked()), this, SLOT(clickTargetList()));

    connect( mClearDataAllBtn, SIGNAL(clicked()), this, SLOT(clickClearDataAll()));

    initialize();
#if defined(Q_OS_MAC)
    layout()->setSpacing(5);
    mFlagGroup->layout()->setSpacing(5);

    mListTab->layout()->setMargin(5);
    mListTab->layout()->setSpacing(5);

    mTreeTab->layout()->setMargin(5);
    mTreeTab->layout()->setSpacing(5);

    mTrustInfoBtn->setFixedWidth(34);
    mTrustDecodeBtn->setFixedWidth(34);
    mUntrustInfoBtn->setFixedWidth(34);
    mUntrustDecodeBtn->setFixedWidth(34);
    mCRLInfoBtn->setFixedWidth(34);
    mCRLDecodeBtn->setFixedWidth(34);
    mTargetInfoBtn->setFixedWidth(34);
    mTargetDecodeBtn->setFixedWidth(34);
    mTargetListBtn->setFixedWidth(34);

#endif
    resize(minimumSizeHint().width(), minimumSizeHint().height());
    mPathValidationBtn->setFocus();
}

CertPVDDlg::~CertPVDDlg()
{
    JS_BIN_reset( &target_ );
}

void CertPVDDlg::setTarget( const QString strPath )
{
    BIN binTarget = {0,0};
    JS_BIN_fileReadBER( strPath.toLocal8Bit().toStdString().c_str(), &binTarget );
    setTarget( &binTarget );
    JS_BIN_reset( &binTarget );
}

void CertPVDDlg::setTarget( const BIN *pTarget )
{
    JCertInfo sCertInfo;

    memset( &sCertInfo, 0x00, sizeof(sCertInfo));
    mTargetDNText->clear();
    JS_BIN_reset( &target_ );

    int ret = JS_PKI_getCertInfo( pTarget, &sCertInfo, NULL );
    if( ret == JSR_OK )
    {
        JS_BIN_copy( &target_, pTarget );
        mTargetDNText->setText( sCertInfo.pSubjectName );
    }

    JS_PKI_resetCertInfo( &sCertInfo );
}

void CertPVDDlg::setPathList( const BINList *pCAList, const BINList *pCRLList )
{
    QString strType;
    const BINList *pCurList = NULL;

    mPathTable->setRowCount(0);

    pCurList = pCAList;

    while( pCurList )
    {
        if( JS_PKI_isSelfSignedCert( &pCurList->Bin ) )
            strType = kTypeTCert;
        else
            strType = kTypeUCert;

        addList( strType, &pCurList->Bin );
        pCurList = pCurList->pNext;
    }

    pCurList = pCRLList;

    while( pCurList )
    {
        strType = kTypeCRL;
        addList( strType, &pCurList->Bin );
        pCurList = pCurList->pNext;
    }
}

int CertPVDDlg::getStatusData( const BIN *pCert, bool bOnline, BIN *pCA, BIN *pCRL, BIN *pOCSP )
{
    int ret = 0;
    JCertInfo sCertInfo;
    JExtensionInfoList *pExtInfoList = NULL;

    QString strAIA_URI;
    QString strCRLDP_URI;

    if( pCert == NULL ) return JSR_ERR;

    if( pCA )
    {
        ret = CertInfoDlg::getCA2( pCert, bOnline, pCA );
        if( ret != 0 )
        {
            berApplet->elog( QString( "failed to get CA: %1" ).arg( JERR(ret)));
            return JSR_PKI_GET_CA_FAIL;
        }
    }

    if( pCRL )
    {
        ret = CertInfoDlg::getCRL2( pCert, bOnline, pCRL );
        if( ret != 0 )
        {
            berApplet->elog( QString( "failed to get CRL: %1" ).arg( JERR(ret)));
            return JSR_PKI_GET_CRL_FAIL;
        }
    }

    if( pOCSP )
    {
        ret = CertInfoDlg::getOCSP2( pCert, pCA, pOCSP );
        if( ret != 0 )
        {
            berApplet->elog( QString( "failed to get OCSP: %1" ).arg( JERR(ret)));
            return JSR_PKI_GET_OCSP_FAIL;
        }
    }

    return ret;
}

int CertPVDDlg::getStatusDataList( const BIN *pCert, bool bOnline, BINList **ppCAList, BINList **ppCRLList, BINList **ppOCSPList )
{
    int ret = 0;
    BIN binCA = {0,0};
    BIN binCert = {0,0};
    BIN *pCRL = NULL;
    BIN *pOCSP = NULL;

    JCertInfo sCertInfo;
    int bSelf = 0;

    if( pCert == NULL ) return JSR_ERR;

    memset( &sCertInfo, 0x00, sizeof(sCertInfo));
    JS_BIN_copy( &binCert, pCert );

    if( ppCRLList ) pCRL = (BIN *)JS_calloc( 1, sizeof(BIN));
    if( ppOCSPList ) pOCSP = (BIN *)JS_calloc( 1, sizeof(BIN));

    while( binCert.nLen > 0 )
    {
        JS_BIN_reset( &binCA );
        if( pCRL ) JS_BIN_reset( pCRL );
        if( pOCSP ) JS_BIN_reset( pOCSP );
        bSelf = 0;

        ret = JS_PKI_getCertInfo2( &binCert, &sCertInfo, NULL, &bSelf );
        if( ret != JSR_OK ) goto end;

        if( bSelf == true )
        {
            berApplet->log( QString( "%1 certificate is self-signed" ).arg( sCertInfo.pSubjectName) );

            JS_PKI_resetCertInfo( &sCertInfo );
            ret = JSR_OK;
            break;
        }

        ret = getStatusData( &binCert, bOnline, &binCA, pCRL, pOCSP );
        if( binCA.nLen <= 0 )
        {
            ret = JSR_PKI_GET_CA_FAIL;
            break;
        }

        if( binCA.nLen > 0 ) JS_BIN_addList( ppCAList, &binCA );
        if( pCRL && pCRL->nLen > 0 )
        {
            JS_BIN_addList( ppCRLList, pCRL );
            JS_BIN_reset( pCRL );
        }

        if( pOCSP && pOCSP->nLen > 0 )
        {
            JS_BIN_addList( ppOCSPList, pOCSP );
            JS_BIN_reset( pOCSP );
        }

        JS_PKI_resetCertInfo( &sCertInfo );
        JS_BIN_reset( &binCert );
        JS_BIN_copy( &binCert, &binCA );
        ret = JSR_PKI_NOT_FULL_CHAIN;
    }

end :
    JS_PKI_resetCertInfo( &sCertInfo );
    JS_BIN_reset( &binCA );
    JS_BIN_reset( &binCert );
    if( pCRL )
    {
        JS_BIN_reset( pCRL );
        JS_free( pCRL );
    }

    if( pOCSP )
    {
        JS_BIN_reset( pOCSP );
        JS_free( pOCSP );
    }

    return ret;
}


void CertPVDDlg::dragEnterEvent(QDragEnterEvent *event)
{
    if (event->mimeData()->hasUrls() || event->mimeData()->hasText()) {
        event->acceptProposedAction();  // 드랍 허용
    }
}

void CertPVDDlg::dropEvent(QDropEvent *event)
{
    if (event->mimeData()->hasUrls()) {
        QList<QUrl> urls = event->mimeData()->urls();

        for (const QUrl &url : urls)
        {
            QString strPath = url.toLocalFile();
            BIN binData = {0,0};
            QString strType;
            int nSelfSign = 0;
            JCertInfo sCertInfo;

            memset( &sCertInfo, 0x00, sizeof(sCertInfo));

            JS_BIN_fileReadBER( strPath.toLocal8Bit().toStdString().c_str(), &binData );

            if( JS_PKI_getCertInfo2( &binData, &sCertInfo, NULL, &nSelfSign) == JSR_OK )
            {
                if( mUseTrustListCheck->isChecked() == true )
                {
                    strType = kTypeUCert;
                }
                else
                {
                    if( nSelfSign == 1 )
                        strType = kTypeTCert;
                    else
                        strType = kTypeUCert;
                }
            }
            else
            {
                if( JS_PKI_isCRL( &binData ) == 1 )
                {
                    strType = kTypeCRL;
                }
                else
                {
                    JS_BIN_reset( &binData );
                    continue;
                }
            }

            addList( strType, strPath );

            JS_BIN_reset( &binData );
            JS_PKI_resetCertInfo( &sCertInfo );
        }
    } else if (event->mimeData()->hasText()) {

    }
}

void CertPVDDlg::changeParamCombo()
{
    QString strParam = mParamCombo->currentText();
    mParamValueText->setToolTip( "" );
    mParamValueText->setToolTip( "" );

    if( strParam == "Policy" )
    {
        mParamValueText->setToolTip( tr("object name or an OID") );
        mParamValueText->setPlaceholderText( "arg" );
    }
    else if( strParam == "Purpose" )
    {
        mParamValueText->setToolTip( tr("sslclient, sslserver, nssslserver, smimesign, smimeencrypt, crlsign, ocsphelper, timestampsign, codesign and any") );
        mParamValueText->setPlaceholderText( "purpose" );
    }
    else if( strParam == "Name" )
    {
        mParamValueText->setToolTip( tr("ssl_client, ssl_server, smime_sign with alias pkcs7, smime_encrypt, code_sign, and default") );
        mParamValueText->setPlaceholderText( "name" );
    }
    else if( strParam == "Depth" )
    {
        mParamValueText->setToolTip( tr("Limit the certificate chain to num intermediate CA certificates.") );
        mParamValueText->setPlaceholderText( "num" );
    }
    else if( strParam == "AuthLevel" )
    {
        mParamValueText->setToolTip( tr("Set the certificate chain authentication security level to level.") );
        mParamValueText->setPlaceholderText( "level" );
    }
    else if( strParam == "HostName" )
    {
        mParamValueText->setToolTip( tr("Verify if hostname matches DNS name") );
        mParamValueText->setPlaceholderText( "hostname" );
    }
    else if( strParam == "Email" )
    {
        mParamValueText->setToolTip( tr("Verify if email matches the email address") );
        mParamValueText->setPlaceholderText( "email" );
    }
    else if( strParam == "IP" )
    {
        mParamValueText->setToolTip( tr("Verify if ip matches the IP address") );
        mParamValueText->setPlaceholderText( "ip" );
    }
    else
    {
        mParamValueText->setPlaceholderText( tr("String value" ) );
    }
}

void CertPVDDlg::initUI()
{
    QStringList sPathLabels = { tr( "Type"), tr( "DN" ) };

    mPathTable->clear();
    mPathTable->horizontalHeader()->setStretchLastSection(true);
    mPathTable->setColumnCount(2);
    mPathTable->setHorizontalHeaderLabels( sPathLabels );
    mPathTable->verticalHeader()->setVisible(false);
    mPathTable->horizontalHeader()->setStyleSheet( kTableStyle );
    mPathTable->setSelectionMode(QAbstractItemView::SingleSelection);
    mPathTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    mPathTable->setEditTriggers(QAbstractItemView::NoEditTriggers);

    QStringList sParamLabels = { tr( "Param"), tr( "Value" ) };

    mParamTable->clear();
    mParamTable->horizontalHeader()->setStretchLastSection(true);
    mParamTable->setColumnCount(2);
    mParamTable->setHorizontalHeaderLabels( sParamLabels );
    mParamTable->verticalHeader()->setVisible(false);
    mParamTable->horizontalHeader()->setStyleSheet( kTableStyle );
    mParamTable->setSelectionMode(QAbstractItemView::SingleSelection);
    mParamTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    mParamTable->setEditTriggers(QAbstractItemView::NoEditTriggers);

    QDateTime dateTime = QDateTime::currentDateTime();
    mVerifyDateTime->setDateTime(dateTime);

    mParamCombo->addItems( kParamList );
    changeParamCombo();

    mTrustPathText->setPlaceholderText( tr( "Trust anchor certificate file path") );
    mUntrustPathText->setPlaceholderText( tr( "Intermediate CA certificate file path" ));
    mCRLPathText->setPlaceholderText( tr("CRL file path" ));

    mPathTree->clear();
    mPathTree->header()->setVisible( false );
    mPathTree->setColumnCount(1);

    QTreeWidgetItem* pathItem = new QTreeWidgetItem;
    pathItem->setIcon( 0, QIcon(":/images/cert_pvd.png" ));
    pathItem->setText( 0, "Certificate Path" );
    mPathTree->insertTopLevelItem( 0, pathItem );

    mPathTab->setCurrentIndex(0);
}

void CertPVDDlg::initialize()
{
    checkATTime();
    mUseTrustListCheck->setChecked(true);
    checkUseTrustList();
}

void CertPVDDlg::addList( const QString strType, const QString strPath )
{
    int ret = 0;
    BIN binData = {0,0};
    QString strDN;
    QIcon icon;
    time_t now_t = time(NULL);

    JS_BIN_fileReadBER( strPath.toLocal8Bit().toStdString().c_str(), &binData );
    if( binData.nLen <= 0 ) return;

    addList( strType, &binData );
    JS_BIN_reset( &binData );
}

void CertPVDDlg::addList( const QString strType, const BIN *pData )
{
    int ret = 0;

    QString strDN;
    QIcon icon;
    time_t now_t = time(NULL);

    if( pData == NULL || pData->nLen <= 0 ) return;

    if( strType == kTypeCRL )
    {
        JCRLInfo sCRLInfo;
        memset( &sCRLInfo, 0x00, sizeof(sCRLInfo));

        ret = JS_PKI_getCRLInfo( pData, &sCRLInfo, NULL, NULL );
        if( ret == JSR_OK )
        {
            strDN = sCRLInfo.pIssuerName;
        }

        icon = getIcon( ICON_CRL, sCRLInfo.tNextUpdate );
        JS_PKI_resetCRLInfo( &sCRLInfo );
    }
    else
    {
        int bSelf = 0;
        JCertInfo sCertInfo;
        memset( &sCertInfo, 0x00, sizeof(sCertInfo));

        ret = JS_PKI_getCertInfo2( pData, &sCertInfo, NULL, &bSelf );
        if( ret == JSR_OK )
        {
            strDN = sCertInfo.pSubjectName;
        }

        if( JS_PKI_isCA( pData ) == 0 )
        {
            berApplet->elog( QString( "DN[%1] is not a CA certificate" ).arg(sCertInfo.pSubjectName) );
            JS_PKI_resetCertInfo( &sCertInfo );
            return;
        }

        if( strType == kTypeTCert )
        {
            icon = getIcon( ICON_TRUST, sCertInfo.tNotAfter );
        }
        else
        {
            icon = getIcon( ICON_CA, sCertInfo.tNotAfter );
        }

        JS_PKI_resetCertInfo( &sCertInfo );
    }

    if( strDN.length() > 0 )
    {
        int row = mPathTable->rowCount();
        QTableWidgetItem *item = new QTableWidgetItem( strType );
        item->setData( Qt::UserRole, getHexString(pData));

        QTableWidgetItem *item1 = new QTableWidgetItem( strDN );
        item1->setIcon( icon );

        mPathTable->insertRow( 0 );
        mPathTable->setRowHeight( 0, 10 );
        mPathTable->setItem( 0, 0, item );
        mPathTable->setItem( 0, 1, item1);
    }

    mPathTab->setCurrentIndex(0);
}

void CertPVDDlg::slotPathMenu( QPoint pos )
{
    QMenu *menu = new QMenu(this);
    QAction* viewAct = new QAction( tr("View" ), this );
    QAction* delAct = new QAction( tr("Delete" ), this );
    QAction* sendAct = new QAction( tr( "Send target" ), this );
    QAction* getCRLAct = new QAction( tr( "Get CRL" ), this );
    QAction* checkOCSPAct = new QAction( tr( "Check OCSP" ), this );

    QModelIndex idx = mPathTable->currentIndex();
    QTableWidgetItem *pItem = mPathTable->item( idx.row(), 0 );
    if( pItem == nullptr ) return;

    QString strType = pItem->text();

    connect( viewAct, SIGNAL(triggered(bool)), this, SLOT(viewData()));
    connect( delAct, SIGNAL(triggered(bool)), this, SLOT(delPath()));
    connect( sendAct, SIGNAL(triggered(bool)), this, SLOT( sendTarget()));
    connect( getCRLAct, SIGNAL(triggered(bool)), this, SLOT(getCRL()));
    connect( checkOCSPAct, SIGNAL(triggered(bool)), this, SLOT(checkOCSP()));

    menu->addAction( viewAct );
    menu->addAction( delAct );

    if( strType == kTypeUCert )
    {
        menu->addAction( sendAct );
        menu->addAction( getCRLAct );
        menu->addAction( checkOCSPAct );
    }

    menu->popup( mPathTable->viewport()->mapToGlobal(pos));
}

void CertPVDDlg::slotPathTreeMenu( QPoint pos )
{
    QMenu *menu = new QMenu(this);
    QAction* viewAct = new QAction( tr("View" ), this );
    QAction* sendPathAct = new QAction( tr("Send Path" ), this );
    QAction* sendAllPathAct = new QAction( tr( "Send All Path" ), this );

    QTreeWidgetItem *item = mPathTree->currentItem();
    if( item == NULL ) return;

    connect( viewAct, SIGNAL(triggered(bool)), this, SLOT(viewTreeData()));
    connect( sendPathAct, SIGNAL(triggered(bool)), this, SLOT(sendTreePath()));
    connect( sendAllPathAct, SIGNAL(triggered(bool)), this, SLOT(sendTreeAllPath()));

    if( item->data(0, Qt::UserRole).toString().length() < 2 )
    {
        menu->addAction( sendAllPathAct );
    }
    else
    {
        int nType = item->data(0, 99 ).toInt();

        menu->addAction( viewAct );

        if( nType == PVD_TRUST || nType == PVD_UNTRUST || nType == PVD_CRL )
            menu->addAction( sendPathAct );
    }

    menu->popup( mPathTree->viewport()->mapToGlobal(pos));
}

void CertPVDDlg::slotParamMenu( QPoint pos )
{
    QMenu *menu = new QMenu(this);
    QAction* delAct = new QAction( tr("Delete" ), this );

    QModelIndex idx = mParamTable->currentIndex();
    QTableWidgetItem *pItem = mParamTable->item( idx.row(), 0 );
    if( pItem == nullptr ) return;

    connect( delAct, SIGNAL(triggered(bool)), this, SLOT(delParam()));

    menu->addAction( delAct );
    menu->popup( mParamTable->viewport()->mapToGlobal(pos));
}

void CertPVDDlg::viewData()
{
    BIN binData = {0,0};

    QModelIndex idx = mPathTable->currentIndex();
    QTableWidgetItem* item = mPathTable->item( idx.row(), 0 );
    if( item == NULL ) return;

    QString strType = item->text();
    QString strData = item->data(Qt::UserRole).toString();
    JS_BIN_decodeHex( strData.toStdString().c_str(), &binData );

    if( strType == kTypeCRL )
    {
        CRLInfoDlg crlInfo;
        crlInfo.setCRL_BIN( &binData );
        crlInfo.exec();
    }
    else
    {
        CertInfoDlg certInfo;
        certInfo.setCertBIN( &binData );
        certInfo.exec();
    }

    JS_BIN_reset( &binData );
}

void CertPVDDlg::viewTreeData()
{
    BIN binData = {0,0};
    QTreeWidgetItem *item = mPathTree->currentItem();

    if( item == NULL ) return;

    QString strData = item->data( 0, Qt::UserRole ).toString();
    JS_BIN_decodeHex( strData.toStdString().c_str(), &binData );

    int nType = item->data( 0, 99 ).toInt();

    if( nType == PVD_CRL )
    {
        CRLInfoDlg crlInfo;
        crlInfo.setCRL_BIN( &binData );
        crlInfo.exec();
    }
    else if( nType == PVD_OCSP )
    {
        OCSPRspDlg ocspRsp;
        ocspRsp.setResponse( &binData );
        ocspRsp.exec();
    }
    else
    {
        CertInfoDlg certInfo;
        certInfo.setCertBIN( &binData );
        certInfo.exec();
    }


    JS_BIN_reset( &binData );
}

void CertPVDDlg::getCRL()
{
    int ret = 0;
    BIN binCert = {0,0};
    BIN binCRL = {0,0};

    QModelIndex idx = mPathTable->currentIndex();
    QTableWidgetItem* item = mPathTable->item( idx.row(), 0 );
    if( item == NULL ) return;

    QString strType = item->text();
    QString strData = item->data(Qt::UserRole).toString();
    JS_BIN_decodeHex( strData.toStdString().c_str(), &binCert );

    ret = CertInfoDlg::getCRL2( &binCert, berApplet->settingsMgr()->getOnlineCA_CRL(), &binCRL );

    if( binCRL.nLen > 0 )
    {
        addList( kTypeCRL, &binCRL );
        berApplet->messageBox( tr("The CRL has been added."), this );
    }
    else
    {
        berApplet->warningBox( tr("CRL information is missing or cannot be retrieved: %1").arg(JERR(ret)), this );
    }

    JS_BIN_reset( &binCert );
    JS_BIN_reset( &binCRL );
}

void CertPVDDlg::checkOCSP()
{
    int ret = 0;
    BIN binCert = {0,0};
    BIN binCA = {0,0};
    BIN binOCSP = {0,0};
    CertIDDlg certID;

    QModelIndex idx = mPathTable->currentIndex();
    QTableWidgetItem* item = mPathTable->item( idx.row(), 0 );
    if( item == NULL ) return;

    QString strType = item->text();
    QString strData = item->data(Qt::UserRole).toString();
    JS_BIN_decodeHex( strData.toStdString().c_str(), &binCert );

    ret = CertInfoDlg::getCA2( &binCert, berApplet->settingsMgr()->onlineCA_CRL(), &binCA );
    if( ret != 0 )
    {
        berApplet->warningBox( tr( "failed to get CA certificate: %1").arg( JERR(ret) ), this);
        goto end;
    }

    ret = CertInfoDlg::getOCSP2( &binCert, &binCA, &binOCSP );
    if( ret != 0 )
    {
        berApplet->warningBox( tr( "failed to get OCSP response: %1").arg( JERR(ret) ), this);
        goto end;
    }

    certID.setResponse( &binOCSP );
    certID.exec();

end :
    JS_BIN_reset( &binCert );
    JS_BIN_reset( &binCA );
    JS_BIN_reset( &binOCSP );
}

void CertPVDDlg::delPath()
{
    QModelIndex idx = mPathTable->currentIndex();
    QTableWidgetItem* item = mPathTable->item( idx.row(), 0 );
    if( item == NULL ) return;

    mPathTable->removeRow( idx.row() );
}

void CertPVDDlg::sendTarget()
{
    BIN binData = {0,0};
    QModelIndex idx = mPathTable->currentIndex();
    QTableWidgetItem* item = mPathTable->item( idx.row(), 0 );
    QTableWidgetItem* item1 = mPathTable->item( idx.row(), 1 );
    if( item == NULL || item1 == NULL ) return;

    QString strData = item->data(Qt::UserRole).toString();
    JS_BIN_decodeHex( strData.toStdString().c_str(), &binData );
    setTarget( &binData );
    JS_BIN_reset( &binData );

    mPathTable->removeRow( idx.row() );
}

void CertPVDDlg::sendTreePath()
{
    BIN binData = {0,0};
    QTreeWidgetItem *item = mPathTree->currentItem();

    if( item == NULL ) return;

    QString strData = item->data( 0, Qt::UserRole ).toString();
    JS_BIN_decodeHex( strData.toStdString().c_str(), &binData );

    int nType = item->data( 0, 99 ).toInt();
    QString strType = _getTypeString( nType );

    addList( strType, &binData );
    JS_BIN_reset( &binData );
}

void CertPVDDlg::sendTreeAllPath()
{
    BIN binData = {0,0};
    int nType = 0;
    QString strType;
    QString strData;

    QTreeWidgetItem *root = mPathTree->topLevelItem(0);

    if( root == NULL ) return;

    int count = root->childCount();

    for( int i = 0; i < count; i++ )
    {
        QTreeWidgetItem *child = root->child(i);
        if( child == NULL ) continue;

        strData = child->data(0, Qt::UserRole).toString();
        JS_BIN_decodeHex( strData.toStdString().c_str(), &binData );
        nType = child->data(0, 99).toInt();
        strType = _getTypeString( nType );

        addList( strType, &binData );
        JS_BIN_reset( &binData );
    }
}

void CertPVDDlg::delParam()
{
    QModelIndex idx = mParamTable->currentIndex();
    QTableWidgetItem* item = mParamTable->item( idx.row(), 0 );
    if( item == NULL ) return;

    mParamTable->removeRow( idx.row() );
}


void CertPVDDlg::clickTrustFind()
{
    QString strPath = mTrustPathText->text();

    QString strFile = berApplet->findFile( this, JS_FILE_TYPE_CERT, strPath );
    if( strFile.length() > 0 )
    {
        mTrustPathText->setText( strFile );
    }
}

void CertPVDDlg::clickUntrustFind()
{
    QString strPath = mUntrustPathText->text();

    QString strFile = berApplet->findFile( this, JS_FILE_TYPE_CERT, strPath );
    if( strFile.length() > 0 )
    {
        mUntrustPathText->setText( strFile );
    }
}

void CertPVDDlg::clickCRLFind()
{
    QString strPath = mCRLPathText->text();

    QString strFile = berApplet->findFile( this, JS_FILE_TYPE_CRL, strPath );
    if( strFile.length() > 0 )
    {
        mCRLPathText->setText( strFile );
    }
}

void CertPVDDlg::clickTargetFind()
{
    QString strPath;

    QString strFile = berApplet->findFile( this, JS_FILE_TYPE_CERT, strPath );
    if( strFile.length() > 0 )
    {
        setTarget( strFile );
    }
}

void CertPVDDlg::checkUseTrustList()
{
    bool bVal = mUseTrustListCheck->isChecked();

    mTrustBtn->setEnabled( !bVal );
    mTrustLabel->setEnabled( !bVal );
    mTrustPathText->setEnabled( !bVal );
    mTrustFindBtn->setEnabled( !bVal );
    mTrustAddBtn->setEnabled( !bVal );
    mTrustInfoBtn->setEnabled( !bVal );
    mTrustDecodeBtn->setEnabled( !bVal );

    mTrustListBtn->setEnabled( bVal );
}

void CertPVDDlg::clickTrustList()
{
//    TrustListDlg trustList;
//    trustList.exec();
    CertManDlg certMan;
    certMan.setMode( ManModeTrust );
    certMan.setTitle( tr( "Trust RootCA List" ));
    certMan.exec();
}

void CertPVDDlg::clickVerifyCert()
{
    int ret = 0;
    char sMsg[1024];

    BIN binTrust = {0,0};
    BIN binUntrust = {0,0};
    BIN binCRL = {0,0};

    time_t now_t = time(NULL);

    QString strTrustPath = mTrustPathText->text();
    QString strUntrustPath = mUntrustPathText->text();
    QString strCLRPath = mCRLPathText->text();

    if( mUseTrustListCheck->isChecked() == false )
    {
        if( strTrustPath.length() > 1 )
        {
            JS_BIN_fileReadBER( strTrustPath.toLocal8Bit().toStdString().c_str(), &binTrust );
        }
        else
        {
            berApplet->warningBox( "Select a trusted certificate", this );
            mTrustPathText->setFocus();
            goto end;
        }
    }

    if( strUntrustPath.length() > 1 )
    {
        JS_BIN_fileReadBER( strUntrustPath.toLocal8Bit().toStdString().c_str(), &binUntrust );
    }
    else
    {
        berApplet->warningBox( "Select a untrusted  certificate", this );
        mUntrustPathText->setFocus();
        goto end;
    }

    if( strCLRPath.length() > 1 )
    {
        JS_BIN_fileReadBER( strCLRPath.toLocal8Bit().toStdString().c_str(), &binCRL );
    }

    if( mUseTrustListCheck->isChecked() == true )
    {
        QString strTrustPath = berApplet->settingsMgr()->trustCertPath();
        ret = JS_PKI_CertVerifyByCAPath( strTrustPath.toLocal8Bit().toStdString().c_str(), &binCRL, &binUntrust, now_t, sMsg );
    }
    else
    {
        ret = JS_PKI_CertVerifyByCA( &binTrust, &binCRL, &binUntrust, now_t, sMsg );
    }
    berApplet->log( QString( "Certificate verification result by CA : %1").arg(ret));

    if( ret == 1 )
    {
        QString strOK = tr( "Certificate verification by CA succeeded" );
        berApplet->messageLog( strOK, this );
    }
    else
    {
        QString strErr = tr( "Certificate verification by CA failed: %1" ).arg(sMsg);
        berApplet->warnLog( strErr, this );
    }

    ret = JS_PKI_verifyCert( &binTrust, &binCRL, &binUntrust, sMsg );
    berApplet->log( QString( "Certificate verification result : %1").arg(ret));
    if( ret != 1 ) berApplet->elog( QString("Certificate verification failed: %1").arg(sMsg));

end :
    JS_BIN_reset( &binTrust );
    JS_BIN_reset( &binUntrust );
    JS_BIN_reset( &binCRL );
}

void CertPVDDlg::clickVerifyCRL()
{
    int ret = 0;
    bool bTrust = true;
    QString strMsg;

    BIN binCRL = {0,0};
    BIN binCA = {0,0};

    QString strCAPath = mTrustPathText->text();
    QString strCRLPath = mCRLPathText->text();

    if( strCAPath.length() < 1 )
    {
        strCAPath = mUntrustPathText->text();
        bTrust = false;
    }

    if( strCAPath.length() < 1 )
    {
        berApplet->warningBox( "Select a trusted certificate or untrust certificate", this );
        goto end;
    }

    if( strCRLPath.length() < 1 )
    {
        berApplet->warningBox( "Select CRL", this );
        mCRLPathText->setFocus();
        goto end;
    }

    JS_BIN_fileReadBER( strCAPath.toLocal8Bit().toStdString().c_str(), &binCA );
    JS_BIN_fileReadBER( strCRLPath.toLocal8Bit().toStdString().c_str(), &binCRL );

    ret = JS_PKI_verifyCRL( &binCRL, &binCA );

    if( ret == 1 )
    {
        strMsg = QString( "CRL verification successful with %1").arg( bTrust ? "Trust Cert" : "Untrust Cert");
        berApplet->messageBox( strMsg, this );
        berApplet->log( strMsg );
    }
    else
    {
        strMsg = QString( "CRL verification failed with %1").arg( bTrust ? "Trust Cert" : "Untrust Cert" );
        berApplet->warningBox( strMsg, this );
        berApplet->elog( strMsg );
    }


end :
    JS_BIN_reset( &binCA );
    JS_BIN_reset( &binCRL );
}

static void _addParamFlag( JNumValList **ppParamList, int nFlag )
{
    JNumVal sNumVal;
    char sFlag[16];
    sprintf( sFlag, "%d", nFlag );

    JS_UTIL_setNumVal( &sNumVal, JS_PVD_VERIFY_FLAG, sFlag );
    JS_UTIL_addNumValList( ppParamList, &sNumVal );
    JS_UTIL_resetNumVal( &sNumVal );
}

static void _addParamValue( JNumValList **ppParamList, int nNum, const char *pValue )
{
    JNumVal sNumVal;
    JS_UTIL_setNumVal( &sNumVal, nNum, pValue );
    JS_UTIL_addNumValList( ppParamList, &sNumVal );
    JS_UTIL_resetNumVal( &sNumVal );
}

static int _getParamID( const QString strParam )
{
    if( strParam.toUpper() == "POLICY" ) return JS_PVD_VERIFY_POLICY;
    else if( strParam.toUpper() == "PURPOSE" ) return JS_PVD_VERIFY_PURPOSE;
    else if( strParam.toUpper() == "NAME" ) return JS_PVD_VERIFY_NAME;
    else if( strParam.toUpper() == "DEPTH" ) return JS_PVD_VERIFY_DEPTH;
    else if( strParam.toUpper() == "AUTHLEVEL" ) return JS_PVD_VERIFY_AUTH_LEVEL;
    else if( strParam.toUpper() == "HOSTNAME" ) return JS_PVD_VERIFY_HOSTNAME;
    else if( strParam.toUpper() == "EMAIL" ) return JS_PVD_VERIFY_EMAIL;
    else if( strParam.toUpper() == "IP" ) return JS_PVD_VERIFY_IP;
    else if( strParam.toUpper() == "FLAG" ) return JS_PVD_VERIFY_FLAG;

    return -1;
}

void CertPVDDlg::clickPolicyCheck()
{
    int ret = 0;

    BIN binCert = {0,0};
    BINList *pCertList = NULL;
    JStrList *pOIDList = NULL;
    JStrList *pCurList = NULL;

//    time_t tCheckTime = 0;

    QString strTrustPath = mTrustPathText->text();
    QString strUntrustPath = mUntrustPathText->text();
    QString strTargetDN = mTargetDNText->text();

    JNumValList *pParamList = NULL;

    int nCount = 0;
    int nExpPolicy = 0;

    if( mUseTrustListCheck->isChecked() == false )
    {
        if( strTrustPath.length() > 1 )
        {
            JS_BIN_fileReadBER( strTrustPath.toLocal8Bit().toStdString().c_str(), &binCert );
            JS_BIN_addList( &pCertList, &binCert );
            JS_BIN_reset( &binCert );
        }
    }

    if( strUntrustPath.length() > 1 )
    {
        JS_BIN_fileReadBER( strUntrustPath.toLocal8Bit().toStdString().c_str(), &binCert );
        JS_BIN_addList( &pCertList, &binCert );
        JS_BIN_reset( &binCert );
    }

    if( strTargetDN.length() < 1 )
    {
        CertManDlg certMan;
        certMan.setMode(ManModeSelCert);
        certMan.setTitle( tr( "Select a certificate") );

        if( certMan.exec() != QDialog::Accepted )
            goto end;

        certMan.getCert( &binCert );
        setTarget( &binCert );
        JS_BIN_reset( &binCert );
    }

    nCount = mPathTable->rowCount();
    for( int i = 0; i < nCount; i++ )
    {
        BIN binData = {0,0};
        QString strType = mPathTable->item( i, 0 )->text();
        QString strData = mPathTable->item( i, 0 )->data(Qt::UserRole).toString();
        JS_BIN_decodeHex( strData.toStdString().c_str(), &binData );

        if( strType == kTypeTCert || strType == kTypeUCert )
        {
            JS_BIN_addList( &pCertList, &binData );
        }

        JS_BIN_reset( &binData );
    }

    if( mATTimeCheck->isChecked() )
    {
        QString strValue = QString( "%1" ).arg( mVerifyDateTime->dateTime().toSecsSinceEpoch() );
        berApplet->log( QString( "CheckTime: %1").arg( strValue ));
        _addParamValue( &pParamList, JS_PVD_VERIFY_ATTIME, strValue.toStdString().c_str() );
    }

    if( mUseCheckTimeCheck->isChecked() && mATTimeCheck->isChecked() == false )
    {
//        _addParamFlag( &pParamList, JS_PVD_FLAG_USE_CHECK_TIME );
        QString strValue = QString( "%1" ).arg( time(NULL) );
        berApplet->log( QString( "CheckTime: %1").arg( strValue ));
        _addParamValue( &pParamList, JS_PVD_VERIFY_ATTIME, strValue.toStdString().c_str() );
    }

    if( mCRLCheckCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_CRL_CHECK );
    if( mIgnoreCriticalCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_IGNORE_CRITICAL );
    if( mX509StrictCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_X509_STRICT );

    if( mPolicyCheckCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_POLICY_CHECK );
    if( mExplicitPolicyCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_EXPLICIT_POLICY );
    if( mInhibitAnyCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_INHIBIT_ANY );
    if( mInhibitMapCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_INHIBIT_MAP );
    if( mTrustedFirstCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_TRUSTED_FIRST );

    /*
    if( mAllowProxyCertsCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_ALLOW_PROXY_CERTS );
    if( mNotifyPolicyCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_NOTIFY_POLICY );
    if( mExtendedCRLSupportCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_EXTENDED_CRL_SUPPORT );
    if( mUseDeltasCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_USE_DELTAS );
    if( mCheckSSSignatureCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_CHECK_SS_SIGNATURE );
    if( mNoALTChainsCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_NO_ALT_CHAINS );
    if( mSuiteB128LOSOnlyCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_SUITEB_128_LOS_ONLY );
    if( mSuiteB192LOSCheck->isChecked() ) _addParamFlag( &pParamList,JS_PVD_FLAG_SUITEB_192_LOS );
    if( mSuiteB128LOSCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_SUITEB_128_LOS );
    */

    if( mPartialChainCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_PARTIAL_CHAIN );
    if( mNoCheckTimeCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_NO_CHECK_TIME );

    nCount = mParamTable->rowCount();
    for( int i = 0; i < nCount; i++ )
    {
        int nID = 0;
        QString strParam = mParamTable->item( i, 0 )->text();
        QString strValue = mParamTable->item( i, 1 )->text();

        nID = _getParamID( strParam );
        if( nID < 0 ) continue;

        _addParamValue( &pParamList, nID, strValue.toStdString().c_str() );
    }

//    tCheckTime = mVerifyDateTime->dateTime().toSecsSinceEpoch();
    JS_BIN_addList( &pCertList, &target_ );
    ret = JS_PKI_CheckPolicy( pCertList, pParamList, &nExpPolicy, &pOIDList );

    pCurList = pOIDList;
    while( pCurList )
    {
        berApplet->log( QString( "Policy OID: %1" ).arg( pCurList->pStr ));
        pCurList = pCurList->pNext;
    }

    berApplet->log( QString( "Check policy results: Ret %1 ExpPolicy: %2").arg(ret).arg( nExpPolicy));
    if( ret == JSR_VALID )
    {
        QString strOK = tr( "Policy check successful [Explicit Policy: %1]" ).arg( nExpPolicy );
        berApplet->messageLog( strOK, this );
    }
    else
    {
        QString strErr;

        if( ret == -2 )
            strErr = tr( "Validation failed: X509_V_FLAG_EXPLICIT_POLICY was requested but policy_oids is empty" );
        else if( ret == -1 )
            strErr = tr( "At least one of the certs contains invalid or inconsistent extensions" );
        else if( ret == 0 )
            strErr = tr( "Internal Error" );

        berApplet->warnLog( QString( "%1 [Explicit Policy:%2 Ret:%3]" ).arg( strErr ).arg( nExpPolicy ).arg( ret ), this );
    }


end :
    if( pCertList ) JS_BIN_resetList( &pCertList );
    if( pParamList ) JS_UTIL_resetNumValList( &pParamList );
    JS_BIN_reset( &binCert );
    if( pOIDList ) JS_UTIL_resetStrList( &pOIDList );
}

void CertPVDDlg::clickPathValidation()
{
    int ret = 0;

    BIN binTrust = {0,0};
    BIN binUntrust = {0,0};
    BIN binCRL = {0,0};
    BIN binTarget = {0,0};

    BINList *pTrustList = NULL;
    BINList *pUntrustList = NULL;
    BINList *pCRLList = NULL;
//    time_t tCheckTime = 0;

    QString strTrustPath = mTrustPathText->text();
    QString strUntrustPath = mUntrustPathText->text();
    QString strCLRPath = mCRLPathText->text();


    JNumValList *pParamList = NULL;

    char sMsg[1024];
    int nCount = 0;
    int nSelfVerify = 0;

    if( mUseTrustListCheck->isChecked() == false )
    {
        if( strTrustPath.length() > 1 )
        {
            JS_BIN_fileReadBER( strTrustPath.toLocal8Bit().toStdString().c_str(), &binTrust );
            JS_BIN_addList( &pTrustList, &binTrust );
            JS_BIN_reset( &binTrust );
        }
    }

    if( strUntrustPath.length() > 1 )
    {
        JS_BIN_fileReadBER( strUntrustPath.toLocal8Bit().toStdString().c_str(), &binUntrust );
        JS_BIN_addList( &pUntrustList, &binUntrust );
        JS_BIN_reset( &binUntrust );
    }

    if( mIncludeCertManCACheck->isChecked() == true )
    {
        QString strPath = berApplet->settingsMgr()->CACertPath();
        QDir dir( strPath );

        for (const QFileInfo &file : dir.entryInfoList(QDir::Files))
        {
            BIN binCA = {0,0};
            QString strName = file.baseName();
            QString strSuffix = file.suffix();

            if( strName.length() != 8 && strSuffix.length() != 1 ) continue;

            JS_BIN_fileReadBER( file.absoluteFilePath().toLocal8Bit().toStdString().c_str(), &binCA );
            if( binCA.nLen < 1 ) continue;

            if( JS_PKI_isCert( &binCA ) != 1 )
            {
                JS_BIN_reset( &binCA );
                continue;
            }

            JS_BIN_addList( &pUntrustList, &binCA );
            JS_BIN_reset( &binCA );
        }
    }

    if( strCLRPath.length() > 1 )
    {
        JS_BIN_fileReadBER( strCLRPath.toLocal8Bit().toStdString().c_str(), &binCRL );
        JS_BIN_addList( &pCRLList, &binCRL );
        JS_BIN_reset( &binCRL );
    }

    if( mIncludeCertManCRLCheck->isChecked() == true )
    {
        QString strPath = berApplet->settingsMgr()->CRLPath();
        QDir dir( strPath );

        for (const QFileInfo &file : dir.entryInfoList(QDir::Files))
        {
            BIN binCRL = {0,0};
            QString strName = file.baseName();
            QString strSuffix = file.suffix();

            if( strName.length() != 8 && strSuffix.length() != 1 ) continue;

            JS_BIN_fileReadBER( file.absoluteFilePath().toLocal8Bit().toStdString().c_str(), &binCRL );
            if( binCRL.nLen < 1 ) continue;

            if( JS_PKI_isCRL( &binCRL ) != 1 )
            {
                JS_BIN_reset( &binCRL );
                continue;
            }

            JS_BIN_addList( &pCRLList, &binCRL );
            JS_BIN_reset( &binCRL );
        }
    }

    QString strTargetDN = mTargetDNText->text();
    if( strTargetDN.length() < 1 )
    {
        CertManDlg certMan;

        certMan.setMode(ManModeSelCert);
        certMan.setTitle( tr( "Select a certificate") );

        if( certMan.exec() != QDialog::Accepted )
            goto end;

        certMan.getCert( &binTarget );
        setTarget( &binTarget );
        JS_BIN_reset( &binTarget );
    }

    if( JS_PKI_isSelfSignedCert2( &binTarget, &nSelfVerify ) == JSR_YES )
    {
        berApplet->log( "The target certificate is self-signed" );

        if( nSelfVerify == JSR_VALID )
            berApplet->log( "The self-signature is valid" );
        else
            berApplet->elog( "The self-signature is invalid" );
    }

    nCount = mPathTable->rowCount();
    for( int i = 0; i < nCount; i++ )
    {
        BIN binData = {0,0};
        QString strType = mPathTable->item( i, 0 )->text();
        QString strData = mPathTable->item( i, 0 )->data(Qt::UserRole).toString();
        JS_BIN_decodeHex( strData.toStdString().c_str(), &binData );

        if( strType == kTypeTCert )
        {
            if( mUseTrustListCheck->isChecked() == false )
            {
                JS_BIN_addList( &pTrustList, &binData );
            }
            else
            {
                berApplet->warnLog( tr( "Trust values are not supported when using a trust list"), this );
            }
        }
        else if( strType == kTypeUCert )
        {
            JS_BIN_addList( &pUntrustList, &binData );
        }
        else if( strType == kTypeCRL )
        {
            JS_BIN_addList( &pCRLList, &binData );
        }

        JS_BIN_reset( &binData );
    }

    if( mATTimeCheck->isChecked() )
    {
        QString strValue = QString( "%1" ).arg( mVerifyDateTime->dateTime().toSecsSinceEpoch() );
        berApplet->log( QString( "CheckTime: %1").arg( strValue ));
        _addParamValue( &pParamList, JS_PVD_VERIFY_ATTIME, strValue.toStdString().c_str() );
    }

    if( mUseCheckTimeCheck->isChecked() && mATTimeCheck->isChecked() == false )
    {
//        _addParamFlag( &pParamList, JS_PVD_FLAG_USE_CHECK_TIME );
        QString strValue = QString( "%1" ).arg( time(NULL) );
        berApplet->log( QString( "CheckTime: %1").arg( strValue ));
        _addParamValue( &pParamList, JS_PVD_VERIFY_ATTIME, strValue.toStdString().c_str() );
    }

    if( mCRLCheckCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_CRL_CHECK );
    if( mCRLCheckAllCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_CRL_CHECK_ALL );
    if( mIgnoreCriticalCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_IGNORE_CRITICAL );
    if( mX509StrictCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_X509_STRICT );

    if( mPolicyCheckCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_POLICY_CHECK );
    if( mExplicitPolicyCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_EXPLICIT_POLICY );
    if( mInhibitAnyCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_INHIBIT_ANY );
    if( mInhibitMapCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_INHIBIT_MAP );

    if( mTrustedFirstCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_TRUSTED_FIRST );
    /*
    if( mAllowProxyCertsCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_ALLOW_PROXY_CERTS );
    if( mNotifyPolicyCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_NOTIFY_POLICY );
    if( mExtendedCRLSupportCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_EXTENDED_CRL_SUPPORT );
    if( mUseDeltasCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_USE_DELTAS );
    if( mCheckSSSignatureCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_CHECK_SS_SIGNATURE );
    if( mNoALTChainsCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_NO_ALT_CHAINS );
    if( mSuiteB128LOSOnlyCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_SUITEB_128_LOS_ONLY );
    if( mSuiteB192LOSCheck->isChecked() ) _addParamFlag( &pParamList,JS_PVD_FLAG_SUITEB_192_LOS );
    if( mSuiteB128LOSCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_SUITEB_128_LOS );
    */

    if( mPartialChainCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_PARTIAL_CHAIN );
    if( mNoCheckTimeCheck->isChecked() ) _addParamFlag( &pParamList, JS_PVD_FLAG_NO_CHECK_TIME );

    nCount = mParamTable->rowCount();
    for( int i = 0; i < nCount; i++ )
    {
        int nID = 0;
        QString strParam = mParamTable->item( i, 0 )->text();
        QString strValue = mParamTable->item( i, 1 )->text();

        nID = _getParamID( strParam );
        if( nID < 0 ) continue;

        _addParamValue( &pParamList, nID, strValue.toStdString().c_str() );
    }

//    tCheckTime = mVerifyDateTime->dateTime().toSecsSinceEpoch();

    if( mUseTrustListCheck->isChecked() )
    {
        QString strTrustPath = berApplet->settingsMgr()->trustCertPath();
        ret = JS_PKI_CertPVD2( strTrustPath.toLocal8Bit().toStdString().c_str(), pUntrustList, pCRLList, pParamList, &target_, sMsg );
    }
    else
    {
        ret = JS_PKI_CertPVD( pTrustList, pUntrustList, pCRLList, pParamList, &target_, sMsg );
    }

    berApplet->log( QString( "Path verification result : %1").arg(ret));
    if( ret == JSR_VALID )
    {
        QString strOK = tr("The certificate path verification is successful.");
        berApplet->messageLog( strOK, this );
    }
    else
    {
        QString strErr = tr( "The certificate path verification failed [%1]" ).arg(sMsg);
        berApplet->warnLog( strErr, this );
    }

end :
    JS_BIN_reset( &binTrust );
    JS_BIN_reset( &binUntrust );
    JS_BIN_reset( &binCRL );
    JS_BIN_reset( &binTarget );

    if( pTrustList ) JS_BIN_resetList( &pTrustList );
    if( pUntrustList ) JS_BIN_resetList( &pUntrustList );
    if( pCRLList ) JS_BIN_resetList( &pCRLList );
    if( pParamList ) JS_UTIL_resetNumValList( &pParamList );
}

void CertPVDDlg::clickTrustInfo()
{
    QString strPath = mTrustPathText->text();
    if( strPath.length() < 1 )
    {
        berApplet->warningBox( "Select a trusted certificate", this );
        mTrustPathText->setFocus();
        return;
    }

    CertInfoDlg certInfoDlg;
    certInfoDlg.setCertPath( strPath );
    certInfoDlg.exec();
}

void CertPVDDlg::clickUntrustInfo()
{
    QString strPath = mUntrustPathText->text();
    if( strPath.length() < 1 )
    {
        berApplet->warningBox( "Select a untrusted certificate", this );
        mUntrustPathText->setFocus();
        return;
    }

    CertInfoDlg certInfoDlg;
    certInfoDlg.setCertPath( strPath );
    certInfoDlg.exec();
}

void CertPVDDlg::clickCRLInfo()
{
    QString strPath = mCRLPathText->text();
    if( strPath.length() < 1 )
    {
        berApplet->warningBox( "Select CRL", this );
        mCRLPathText->setFocus();
        return;
    }

    CRLInfoDlg crlInfoDlg;
    crlInfoDlg.setCRLPath( strPath );
    crlInfoDlg.exec();
}

void CertPVDDlg::clickTargetInfo()
{
    if( target_.nLen < 1 )
    {
        berApplet->warningBox( "Select target certificate", this );
        return;
    }

    CertInfoDlg certInfoDlg;
    certInfoDlg.setCertBIN( &target_ );
    certInfoDlg.exec();
}

void CertPVDDlg::clickTrustAdd()
{
    QString strPath = mTrustPathText->text();

    if( strPath.length() < 1 )
    {
        CertManDlg certMan;
        certMan.setMode(ManModeSelCA);
        certMan.setTitle( tr( "Select a trusted CA certificate" ));

        if( certMan.exec() != QDialog::Accepted )
            return;

        strPath = certMan.getSeletedCAPath();
        if( strPath.length() < 1 )
        {
            berApplet->warningBox( "Select a trusted CA certificate", this );
            return;
        }
        else
        {
            mTrustPathText->setText( strPath );
        }
    }

    addList( kTypeTCert, strPath );
    mTrustPathText->clear();
}

void CertPVDDlg::clickUntrustAdd()
{
    QString strPath = mUntrustPathText->text();

    if( strPath.length() < 1 )
    {
        CertManDlg certMan;
        certMan.setMode(ManModeSelCA);
        certMan.setTitle( tr( "Select untrust CA certificate" ));
        if( certMan.exec() != QDialog::Accepted )
            return;

        strPath = certMan.getSeletedCAPath();
        if( strPath.length() < 1 )
        {
            berApplet->warningBox( "Select a untrusted CA certificate", this );
            return;
        }
        else
        {
            mUntrustPathText->setText( strPath );
        }
    }

    addList( kTypeUCert, strPath );
    mUntrustPathText->clear();
}

void CertPVDDlg::clickCRLAdd()
{
    QString strPath = mCRLPathText->text();

    if( strPath.length() < 1 )
    {
        CertManDlg certMan;
        certMan.setMode(ManModeSelCRL);
        certMan.setTitle( tr( "Select CRL" ));
        if( certMan.exec() != QDialog::Accepted )
            return;

        strPath = certMan.getSeletedCRLPath();
        if( strPath.length() < 1 )
        {
            berApplet->warningBox( "Select CRL", this );
            return;
        }
        else
        {
            mCRLPathText->setText( strPath );
        }
    }

    addList( kTypeCRL, strPath );
    mCRLPathText->clear();
}

void CertPVDDlg::clickListClear()
{   
    mPathTable->setRowCount( 0 );
}

void CertPVDDlg::clickMakePath()
{
    int ret = 0;
    int count = 0;

    BIN binTarget = {0,0};
    BINList *pCAList = NULL;
    const BINList *pCurList = NULL;

    bool bOnline = berApplet->settingsMgr()->onlineCA_CRL();
    mPathTree->clear();

    QTreeWidgetItem* pathItem = new QTreeWidgetItem;
    pathItem->setIcon( 0, QIcon(":/images/cert_pvd.png" ));
    pathItem->setText( 0, "Certificate Path" );
    mPathTree->insertTopLevelItem( 0, pathItem );

    QString strTargetDN = mTargetDNText->text();
    if( strTargetDN.length() < 1 )
    {
        CertManDlg certMan;

        certMan.setMode(ManModeSelCert);
        certMan.setTitle( tr( "Select a certificate") );

        if( certMan.exec() != QDialog::Accepted )
            goto end;

        certMan.getCert( &binTarget );
        setTarget( &binTarget );
    }
    else {
        JS_BIN_copy( &binTarget, &target_ );
    }

    JS_BIN_addList( &pCAList, &binTarget );

    ret = getStatusDataList( &binTarget, bOnline, &pCAList, NULL, NULL );

    count = JS_BIN_countList( pCAList );
    for( int i = 0; i < count; i++ )
    {
        int bSelf = 0;
        JCertInfo sCertInfo;
        BIN binCRL = {0,0};
        BIN binOCSP = {0,0};
        BIN binCA = {0,0};

        pCurList = JS_BIN_getListAt( i, pCAList );

        ret = JS_PKI_getCertInfo2( &pCurList->Bin, &sCertInfo, NULL, &bSelf );
        if( ret != CKR_OK ) continue;

        QTreeWidgetItem *item = new QTreeWidgetItem;
        item->setText( 0, sCertInfo.pSubjectName );
        item->setData(0, Qt::UserRole, getHexString(&pCurList->Bin));

        if( i == 0 )
        {
            item->setIcon( 0, getIcon(ICON_CERT, sCertInfo.tNotAfter ));
            item->setData(0, 99, PVD_CERT );
        }
        else
        {
            if( bSelf == true )
            {
                item->setIcon( 0, getIcon(ICON_TRUST, sCertInfo.tNotAfter));
                item->setData(0, 99, PVD_TRUST);
            }
            else
            {
                item->setIcon( 0, getIcon(ICON_CA, sCertInfo.tNotAfter ));
                item->setData(0, 99, PVD_UNTRUST);
            }
        }

        getStatusData( &pCurList->Bin, bOnline, &binCA, &binCRL, &binOCSP );

        if( binCRL.nLen > 0 )
        {
            QTreeWidgetItem *crl = new QTreeWidgetItem;
            crl->setText( 0, "CRL" );
            crl->setIcon( 0, getIcon(ICON_CRL));
            crl->setData(0, Qt::UserRole, getHexString(&binCRL ));
            crl->setData(0, 99, PVD_CRL );
            item->addChild( crl );
        }

        if( binOCSP.nLen > 0 )
        {
            QTreeWidgetItem *ocsp = new QTreeWidgetItem;
            ocsp->setText( 0, "OCSP" );
            ocsp->setIcon( 0, getIcon(ICON_OCSP));
            ocsp->setData(0, Qt::UserRole, getHexString(&binOCSP));
            ocsp->setData(0, 99, PVD_OCSP);
            item->addChild( ocsp );
        }

        pathItem->insertChild( 0, item );

        JS_PKI_resetCertInfo( &sCertInfo );
        JS_BIN_reset( &binCRL );
        JS_BIN_reset( &binOCSP );
    }

    mPathTree->expandAll();
    mPathTab->setCurrentIndex(1);

end :
    JS_BIN_reset( &binTarget );
    if( pCAList ) JS_BIN_resetList( &pCAList );
}

void CertPVDDlg::clickPathClear()
{
    mTrustPathText->clear();
    mUntrustPathText->clear();
    mCRLPathText->clear();
    mTargetDNText->clear();
    mPathTree->clear();

    QTreeWidgetItem* pathItem = new QTreeWidgetItem;
    pathItem->setIcon( 0, QIcon(":/images/cert_pvd.png" ));
    pathItem->setText( 0, "Certificate Path" );
    mPathTree->insertTopLevelItem( 0, pathItem );
}

void CertPVDDlg::checkATTime()
{
    bool bVal = mATTimeCheck->isChecked();
    mVerifyDateTime->setEnabled(bVal);

    mUseCheckTimeCheck->setDisabled( bVal );
}

void CertPVDDlg::clickParamAdd()
{
    QString strName = mParamCombo->currentText();
    QString strValue = mParamValueText->text();

    if( strValue.length() < 1 )
    {
        berApplet->warningBox( "Please enter parameter value", this );
        mParamValueText->setFocus();
        return;
    }

    int row = mParamTable->rowCount();
    mParamTable->insertRow( 0 );
    mParamTable->setRowHeight( 0, 10 );
    mParamTable->setItem( 0, 0, new QTableWidgetItem( strName ));
    mParamTable->setItem( 0, 1, new QTableWidgetItem( strValue ));

    mParamValueText->clear();
}

void CertPVDDlg::clickParamListClear()
{    
    mParamTable->setRowCount(0);
}

void CertPVDDlg::clickTrustDecode()
{
    BIN binData = {0,0};
    QString strPath = mTrustPathText->text();

    if( strPath.length() < 1 )
    {
        berApplet->warningBox( "Select a trusted certificate", this );
        mTrustPathText->setFocus();
        return;
    }

    JS_BIN_fileReadBER( strPath.toLocal8Bit().toStdString().c_str(), &binData );

    if( binData.nLen < 1 )
    {
        berApplet->warningBox( tr("failed to read data"), this );
        return;
    }

    berApplet->decodeData( &binData, strPath );

    JS_BIN_reset( &binData );
}

void CertPVDDlg::clickUntrustDecode()
{
    BIN binData = {0,0};
    QString strPath = mUntrustPathText->text();

    if( strPath.length() < 1 )
    {
        berApplet->warningBox( "Select a untrusted certificate", this );
        mUntrustPathText->setFocus();
        return;
    }

    JS_BIN_fileReadBER( strPath.toLocal8Bit().toStdString().c_str(), &binData );

    if( binData.nLen < 1 )
    {
        berApplet->warningBox( tr("failed to read data"), this );
        return;
    }

    berApplet->decodeData( &binData, strPath );

    JS_BIN_reset( &binData );
}

void CertPVDDlg::clickCRLDecode()
{
    BIN binData = {0,0};
    QString strPath = mCRLPathText->text();

    if( strPath.length() < 1 )
    {
        berApplet->warningBox( "Select CRL", this );
        mCRLPathText->setFocus();
        return;
    }

    JS_BIN_fileReadBER( strPath.toLocal8Bit().toStdString().c_str(), &binData );

    if( binData.nLen < 1 )
    {
        berApplet->warningBox( tr("failed to read data"), this );
        return;
    }

    berApplet->decodeData( &binData, strPath );

    JS_BIN_reset( &binData );
}

void CertPVDDlg::clickTargetDecode()
{
    if( target_.nLen < 1 )
    {
        berApplet->warningBox( "Select a target certificate", this );
        return;
    }

    berApplet->decodeData( &target_ );
}

void CertPVDDlg::clickTargetList()
{
    BINList *pCAList = NULL;
    BINList *pCRLList = NULL;

    if( target_.nLen < 1 )
    {
        berApplet->warningBox( "Select a target certificate", this );
        return;
    }

    getStatusDataList( &target_, berApplet->settingsMgr()->onlineCA_CRL(), &pCAList, &pCRLList, NULL );
    setPathList( pCAList, pCRLList );

    if( pCAList ) JS_BIN_resetList( &pCAList );
    if( pCRLList ) JS_BIN_resetList( &pCRLList );
}

void CertPVDDlg::clickClearDataAll()
{
    clickListClear();
    clickPathClear();
    clickParamListClear();

    mTrustPathText->clear();
    mUntrustPathText->clear();
    mCRLPathText->clear();
    mTargetDNText->clear();
    mParamValueText->clear();

    mUseCheckTimeCheck->setChecked(false);
    mCRLCheckCheck->setChecked(false);
    mCRLCheckAllCheck->setChecked(false);
    mIgnoreCriticalCheck->setChecked(false);
    mX509StrictCheck->setChecked(false);

    mPolicyCheckCheck->setChecked(false);
    mExplicitPolicyCheck->setChecked(false);
    mInhibitAnyCheck->setChecked(false);
    mInhibitMapCheck->setChecked(false);
    mTrustedFirstCheck->setChecked(false);

    /*
    mNotifyPolicyCheck->setChecked(false);
    mExtendedCRLSupportCheck->setChecked(false);
    mUseDeltasCheck->setChecked(false);
    mCheckSSSignatureCheck->setChecked(false);
    mNoALTChainsCheck->setChecked(false);
    mAllowProxyCertsCheck->setChecked(false);
    mSuiteB128LOSCheck->setChecked(false);
    mSuiteB192LOSCheck->setChecked(false);
    mSuiteB128LOSOnlyCheck->setChecked(false);
    */

    mPartialChainCheck->setChecked(false);
    mNoCheckTimeCheck->setChecked(false);
}
