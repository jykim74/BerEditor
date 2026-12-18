#include <QPrinter>
#include <QPainter>
#include <QPrintDialog>
#include <QPrintPreviewDialog>
#include <QDragEnterEvent>
#include <QDropEvent>
#include <QMimeData>
#include <QDateTime>

#include "text_view_dlg.h"
#include "common.h"
#include "ber_applet.h"

#include "ber_model.h"
#include "ttlv_tree_model.h"
#include "ttlv_tree_item.h"
#include "settings_mgr.h"

#include "js_kms.h"

TextViewDlg::TextViewDlg(QWidget *parent)
    : QDialog(parent)
{
    setupUi(this);
    setAcceptDrops(true);

    initUI();

    memset( &data_, 0x00, sizeof(BIN));
    base_offset_ = 0;

    connect( mCloseBtn, SIGNAL(clicked()), this, SLOT(close()));
    connect( mPrintBtn, SIGNAL(clicked()), this, SLOT(clickPrint()));
    connect( mPrintPreviewBtn, SIGNAL(clicked()), this, SLOT(filePrintPreview()));
    connect( mFindBtn, SIGNAL(clicked()), this, SLOT(clickFind()));
    connect( mHexRadio, SIGNAL(clicked()), this, SLOT(checkHex()));
    connect( mStringRadio, SIGNAL(clicked()), this, SLOT(checkString()));
    connect( mViewInfoCheck, SIGNAL(clicked()), this, SLOT(checkShowInfo()));

#if defined(Q_OS_MAC)
    layout()->setSpacing(5);
#endif
    resize(minimumSizeHint().width(), minimumSizeHint().height());
}

TextViewDlg::~TextViewDlg()
{
    JS_BIN_reset( &data_ );
    base_offset_ = 0;
}

void TextViewDlg::initUI()
{
    mStringRadio->setChecked(true);
    mDataText->setLineWrapMode(QPlainTextEdit::NoWrap);
    mViewInfoCheck->setEnabled( false );
}

void TextViewDlg::setData( const BIN *pData, int offset )
{
    JS_BIN_reset( &data_ );
    JS_BIN_copy( &data_, pData );

    base_offset_ = offset;

    int ret = JS_KMS_isTTLV( &data_ );

    if( ret == 1 )
    {
        parseTTLV();
    }
    else
    {
        parseBER();
    }

    setWindowTitle( tr( "Text View") );
}

void TextViewDlg::log( const QString strLog, bool bNL )
{
    QTextCursor cursor = mDataText->textCursor();

    QTextCharFormat format;
    cursor.mergeCharFormat(format);

    if( bNL == true )
        cursor.insertText( QString( "%1\n" ).arg(strLog) );
    else
        cursor.insertText( strLog );

    mDataText->setTextCursor( cursor );
}

void  TextViewDlg::log( int nSpace, const QString strLog, bool bNL )
{
    QString strSpace;
    QTextCursor cursor = mDataText->textCursor();

    QTextCharFormat format;
    cursor.mergeCharFormat(format);

    if( bNL == true )
        cursor.insertText( QString( "%1%2\n" ).arg( strSpace, nSpace, QLatin1Char( ' ' )).arg(strLog) );
    else
        cursor.insertText( QString( "%1%2" ).arg( strSpace, nSpace, QLatin1Char( ' ' )).arg(strLog));

    mDataText->setTextCursor( cursor );
}

void TextViewDlg::log( const QString strHead, int nSpace, const QString strValue, bool bNL )
{
    QString strSpace;
    QTextCursor cursor = mDataText->textCursor();

    QTextCharFormat format;
    cursor.mergeCharFormat(format);

    if( bNL == true )
        cursor.insertText( QString( "%1%2%3\n" ).arg( strHead ).arg( strSpace, nSpace, QLatin1Char( ' ' )).arg(strValue) );
    else
        cursor.insertText( QString( "%1%2%3" ).arg( strHead ).arg( strSpace, nSpace, QLatin1Char( ' ' )).arg(strValue));

    mDataText->setTextCursor( cursor );
}

 void TextViewDlg::line()
{
    log( "==================================================================");
}

void TextViewDlg::logBIN( int nSpace, const BIN *pData )
{
    int nLeft = pData->nLen;
    int nPos = 0;
    int kBlockSize = 16;

    while( nLeft > 0 )
    {
        int nSize = 0;
        BIN binPart = {0,0};

        if( nLeft > kBlockSize )
            nSize = 16;
        else
            nSize = nLeft;

        binPart.pVal = &pData->pVal[nPos];
        binPart.nLen = nSize;

        log( nSpace, QString( "%1" ).arg( getHexString(&binPart)));

        nPos += nSize;
        nLeft -= nSize;
    }
}

void TextViewDlg::logBIN( const QString strHead, int nSpace, const BIN *pData )
{
    int nLeft = pData->nLen;
    int nPos = 0;
    int kBlockSize = 16;

    while( nLeft > 0 )
    {
        int nSize = 0;
        BIN binPart = {0,0};

        if( nLeft > kBlockSize )
            nSize = 16;
        else
            nSize = nLeft;

        binPart.pVal = &pData->pVal[nPos];
        binPart.nLen = nSize;

        log( strHead, nSpace, QString( "%1" ).arg( getHexString(&binPart)));

        nPos += nSize;
        nLeft -= nSize;
    }
}

void TextViewDlg::logBIN2( int nOffset, int nSpace, const BIN *pData, bool bInfo )
{
    int nLeft = pData->nLen;
    int nPos = 0;
    int kBlockSize = 16;

    while( nLeft > 0 )
    {
        int nSize = 0;
        BIN binPart = {0,0};
        QString strAddr = QString( "%1: " ).arg( nOffset + nPos, 6, 16, QLatin1Char('0'));
        QString strLine;


        if( nLeft > kBlockSize )
            nSize = 16;
        else
            nSize = nLeft;

        binPart.pVal = &pData->pVal[nPos];
        binPart.nLen = nSize;

        strLine = getHexString2( &binPart );

        if( bInfo == true )
        {
            char *pDump = NULL;
            int nWidth = 64 - strLine.length() - nSpace;
            if( nWidth < 3 ) nWidth = 3;

            JS_BIN_dumpString( &binPart, &pDump );

            QString strEmpty;
            strLine += QString( "%1" ).arg( strEmpty, nWidth, QLatin1Char(' '));
            strLine += QString( "; %1" ).arg( pDump );

            if( pDump ) JS_free( pDump );
        }

        log( strAddr, nSpace, strLine );

        nPos += nSize;
        nLeft -= nSize;
    }
}

void TextViewDlg::logBIN2( int nOffset, const QString strHead, int nSpace, const BIN *pData, bool bInfo )
{
    int nLeft = pData->nLen;
    int nPos = 0;
    int kBlockSize = 16;

    while( nLeft > 0 )
    {
        int nSize = 0;
        BIN binPart = {0,0};
        QString strAddr = QString( "%1: " ).arg( nOffset + nPos, 6, 16, QLatin1Char('0'));
        QString strPost = QString( "%1 %2" ).arg( strAddr ).arg( strHead );
        QString strLine;

        if( nLeft > kBlockSize )
            nSize = 16;
        else
            nSize = nLeft;

        binPart.pVal = &pData->pVal[nPos];
        binPart.nLen = nSize;

        strLine = getHexString2( &binPart );

        if( bInfo == true )
        {
            char *pDump = NULL;
            int nWidth = 64 - strLine.length() - nSpace;
            if( nWidth < 3 ) nWidth = 3;

            JS_BIN_dumpString( &binPart, &pDump );

            QString strEmpty;
            strLine += QString( "%1" ).arg( strEmpty, nWidth, QLatin1Char(' '));
            strLine += QString( "; %1" ).arg( pDump );
        }

        log( strPost, nSpace, strLine );

        nPos += nSize;
        nLeft -= nSize;
    }
}

void TextViewDlg::dragEnterEvent(QDragEnterEvent *event)
{
    if (event->mimeData()->hasUrls() || event->mimeData()->hasText()) {
        event->acceptProposedAction();  // 드랍 허용
    }
}

void TextViewDlg::dropEvent(QDropEvent *event)
{
    char *pOut = NULL;

    if (event->mimeData()->hasUrls()) {
        QList<QUrl> urls = event->mimeData()->urls();

        for (const QUrl &url : urls)
        {
            berApplet->log( QString( "url: %1").arg( url.toLocalFile() ));
            JS_BIN_reset( &data_ );
            JS_BIN_fileReadBER( url.toLocalFile().toLocal8Bit().toStdString().c_str(), &data_ );
            setWindowTitle( tr( "Text View - %1").arg( url.toLocalFile() ));
            break;
        }
    } else if (event->mimeData()->hasText()) {

    }
}

void TextViewDlg::clickPrint()
{
    QPrinter printer;
    QPrintDialog dialog( &printer, this );

    if (dialog.exec() == QDialog::Accepted) {
        QPainter painter(&printer);
        mDataText->print(&printer);
        this->render(&painter);   // QDialog 내용 출력
    }
}

void TextViewDlg::printPreview(QPrinter *printer)
{
#ifdef QT_NO_PRINTER
    Q_UNUSED(printer);
#else
    mDataText->print( printer );
#endif
}

void TextViewDlg::filePrintPreview()
{
#if QT_CONFIG(printpreviewdialog)
    QPrinter printer(QPrinter::HighResolution);
    QPrintPreviewDialog preview(&printer, this);
    connect(&preview, &QPrintPreviewDialog::paintRequested, this, &TextViewDlg::printPreview);
    preview.exec();
#endif
}

void TextViewDlg::clickFind()
{
    QString strPath = berApplet->curFilePath();

    QString strFileName = berApplet->findFile( this, JS_FILE_TYPE_BIN, strPath );

    if( strFileName > 0 )
    {
        JS_BIN_reset( &data_ );
        base_offset_ = 0;
        JS_BIN_fileReadBER( strFileName.toLocal8Bit().toStdString().c_str(), &data_ );

        int ret = JS_KMS_isTTLV( &data_ );

        if( ret == 1 )
        {
            parseTTLV();
        }
        else
        {
            parseBER();
        }

        setWindowTitle( tr( "Text View - %1").arg( strFileName ));
    }
}

void TextViewDlg::checkHex()
{
    int ret = JS_KMS_isTTLV( &data_ );

    mViewInfoCheck->setEnabled( true );

    if( ret == 1 )
    {
        parseTTLV();
    }
    else
    {
        parseBER();
    }
}

void TextViewDlg::checkString()
{
    int ret = JS_KMS_isTTLV( &data_ );

    mViewInfoCheck->setEnabled( false );

    if( ret == 1 )
    {
        parseTTLV();
    }
    else
    {
        parseBER();
    }
}

void TextViewDlg::checkShowInfo()
{
    int ret = JS_KMS_isTTLV( &data_ );

    if( ret == 1 )
    {
        parseTTLV();
    }
    else
    {
        parseBER();
    }
}

void TextViewDlg::parseBER()
{
    BerModel berModel;
    bool bExpand = berApplet->settingsMgr()->autoExpand();

    berModel.setBER( &data_ );
    berModel.parseTree( bExpand );

    mDataText->clear();

    if( mHexRadio->isChecked() )
        textHex( &berModel );
    else
        textString( &berModel );

    mDataText->moveCursor( QTextCursor::Start );
}

void TextViewDlg::parseTTLV()
{
    TTLVTreeModel ttlvModel;

    ttlvModel.setTTLV( &data_ );
    ttlvModel.parseTree();

    TTLVTreeView* treeView = ttlvModel.getTreeView();

    mDataText->clear();

    if( mHexRadio->isChecked() )
        textHex( &ttlvModel );
    else
        textString( &ttlvModel );

    mDataText->moveCursor( QTextCursor::Start );
}

void TextViewDlg::textHex( BerModel *pModel )
{
    int nSpace = 3;
    BerTreeView* treeView = pModel->getTreeView();
    BerItem *curItem = NULL;
    bool bInfo = mViewInfoCheck->isChecked();

    curItem = treeView->getNext( curItem );

    while( curItem )
    {
        QString strHead;
        QString strLine;
        int nLevel = curItem->GetLevel() * nSpace;

        BIN binHeader = {0,0};
        JS_BIN_set( &binHeader, curItem->header_, curItem->header_size_ );

        strHead = QString( "%1: " ).arg( curItem->GetOffset() + base_offset_, 6, 16, QLatin1Char('0') );
        strLine += QString( "%1" ).arg( getHexString2( &binHeader ) );
        if( bInfo == true )
        {
            int nWidth = 64 - strLine.length() - nLevel;
            if( nWidth < nSpace ) nWidth = nSpace;

            QString strEmpty;
            strLine += QString( "%1" ).arg( strEmpty, nWidth, QLatin1Char(' '));
            strLine += QString( "; %1 (%2 Bytes)" )
                           .arg( curItem->GetTagString() )
                           .arg( curItem->GetLength() );
        }

        log( strHead, nLevel, strLine );

        if( curItem->isConstructed() == false )
        {
            BIN binVal = {0,0};

            if( curItem->isType( JS_BITSTRING ) )
            {
                unsigned char cUnused = data_.pVal[curItem->offset_ + curItem->header_size_];
                strLine = getHexString( &cUnused, 1 );

                if( bInfo == true )
                {
                    int nWidth = 64 - strLine.length() - nLevel - nSpace;
                    if( nWidth < nSpace ) nWidth = nSpace;

                    QString strEmpty;
                    strLine += QString( "%1" ).arg( strEmpty, nWidth, QLatin1Char(' '));
                    strLine += QString( "; %1 unused bits" ).arg( cUnused );
                }

                log( strHead, nLevel + nSpace, strLine );

                binVal.pVal = &data_.pVal[curItem->offset_ + curItem->header_size_+1];
                binVal.nLen = curItem->length_ - 1;
            }
            else
            {
                binVal.pVal = &data_.pVal[curItem->offset_ + curItem->header_size_];
                binVal.nLen = curItem->length_;
            }

            logBIN2( base_offset_ + curItem->GetOffset() + curItem->GetHeaderSize(), nLevel + nSpace, &binVal, bInfo );
        }

        curItem = treeView->getNext( curItem );
        JS_BIN_reset( &binHeader );
    }
}

void TextViewDlg::textString( BerModel *pModel )
{
    int nSpace = 2;

    line();
    log( "| Offset | Depth | Length | Tag (Type) and Value" );
    line();

    BerTreeView* treeView = pModel->getTreeView();
    BerItem *curItem = NULL;

    curItem = treeView->getNext( curItem );

    while( curItem )
    {
        QString strLine;
        int nDepth = curItem->GetLevel() * nSpace;

        QString strS = " ";
        if( nDepth == 0 ) strS = "";

        QString strVal = "";

        strLine = QString( "| %1 | %2 | %3 |%4 %5 :")
                      .arg( curItem->GetOffset() + base_offset_, 6, 10, QLatin1Char(' ') )
                      .arg( curItem->GetLevel(), 5, 10, QLatin1Char(' ') )
                      .arg( curItem->GetLength(), 6, 10, QLatin1Char(' ') )
                      .arg( strS, nDepth, QLatin1Char( ' '))
                      .arg( curItem->GetTagString() );

        if( curItem->isConstructed() == false )
        {
            if( curItem->isType( JS_BITSTRING ) )
            {
                BIN binData = {0,0};
                QString strHead = QString( "|        |       |        | " );
                int nUnusedBits = data_.pVal[curItem->offset_ + curItem->header_size_];

                binData.pVal = &data_.pVal[curItem->offset_ + curItem->header_size_ + 1];
                binData.nLen = curItem->length_ - 1;

                strLine += QString( " Unused Bits : %1" ).arg( nUnusedBits );

                log( strLine );
                logBIN( strHead, nDepth + nSpace, &binData );
            }
            else
            {
                if( curItem->length_ <= 64 )
                {
                    strVal = curItem->GetValueString( &data_ );
                    strLine += QString( " %1" ).arg( strVal );

                    log( strLine );
                }
                else
                {
                    BIN binData = {0,0};
                    QString strHead = QString( "|        |       |        | " );
                    binData.pVal = &data_.pVal[curItem->offset_ + curItem->header_size_];
                    binData.nLen = curItem->length_;

                    log( strLine );
                    logBIN( strHead, nDepth + nSpace, &binData );
                }
            }
        }
        else
        {
            log( strLine );
        }

        curItem = treeView->getNext( curItem );
    }

    line();
}

void TextViewDlg::textHex( TTLVTreeModel *pModel )
{
    int nSpace = 3;
    TTLVTreeView* treeView = pModel->getTreeView();
    TTLVTreeItem *curItem = NULL;
    bool bInfo = mViewInfoCheck->isChecked();

    curItem = treeView->getNext( curItem );

    while( curItem )
    {
        QString strHead;
        QString strLine;
        int nLevel = curItem->getLevel() * nSpace;

        strHead = QString( "%1: ").arg( curItem->getOffset() + base_offset_, 6, 16, QLatin1Char('0'));

        strLine += QString( "%1" ).arg( getHexString2( &curItem->header_ ) );
        if( bInfo == true )
        {
            int nWidth = 64 - strLine.length() - nLevel;
            if( nWidth < nSpace ) nWidth = nSpace;
            QString strEmpty;

            strLine += QString( "%1" ).arg( strEmpty, nWidth, QLatin1Char(' '));
            strLine += QString( "; %1 (%2 Bytes)" ).arg( curItem->getTagName() ).arg( curItem->getLength() );
        }

        log( strHead, nLevel, strLine );

        if( curItem->isStructure() == false )
        {
            BIN binVal = {0,0};
            binVal.pVal = &data_.pVal[curItem->getOffset() + JS_TTLV_HEADER_SIZE];
            binVal.nLen = curItem->getLength();

            logBIN2( base_offset_ + curItem->getOffset() + JS_TTLV_HEADER_SIZE, nLevel + nSpace, &binVal, bInfo );
        }

        curItem = treeView->getNext( curItem );
    }
}

void TextViewDlg::textString( TTLVTreeModel *pModel )
{
    int nSpace = 2;
    line();
    log( "| Offset | Depth | Length | Tag and Value" );
    line();

    TTLVTreeView* treeView = pModel->getTreeView();
    TTLVTreeItem *curItem = NULL;

    curItem = treeView->getNext( curItem );

    while( curItem )
    {
        QString strLine;
        QString strS = " ";

        int nDepth = curItem->getLevel() * nSpace;
        if( nDepth == 0 ) strS = "";

        QString strVal = "";

        strLine = QString( "| %1 | %2 | %3 |%4 %5 :")
                      .arg( curItem->getOffset() + base_offset_, 6, 10, QLatin1Char(' ') )
                      .arg( curItem->getLevel(), 5, 10, QLatin1Char(' ') )
                      .arg( curItem->getLength(), 6, 10, QLatin1Char(' ') )
                      .arg( strS, nDepth, QLatin1Char( ' '))
                      .arg( curItem->getTagName() );

        if( curItem->isStructure() == false )
        {
            strVal = curItem->getPrintValue( &data_ );

            if( curItem->getLength() <= 64 )
            {
                strVal = curItem->getPrintValue( &data_ );
                strLine += QString( " %1" ).arg( strVal );

                log( strLine );
            }
            else
            {
                BIN binData = {0,0};
                QString strHead = QString( "|        |       |        | " );
                binData.pVal = &data_.pVal[curItem->getOffset() + JS_TTLV_HEADER_SIZE];
                binData.nLen = curItem->getLength();

                log( strLine );
                logBIN( strHead, nDepth + nSpace, &binData );
            }
        }
        else
        {
            log( strLine );
        }

        curItem = treeView->getNext( curItem );
    }

    line();
}
