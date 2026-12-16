#include <QDir>
#include <QFileInfo>

#include "link_man_dlg.h"
#include "common.h"
#include "ber_applet.h"
#include "settings_mgr.h"

LinkManDlg::LinkManDlg(QWidget *parent) :
    QDialog(parent)
{
    setupUi(this);

    connect( mCloseBtn, SIGNAL(clicked()), this, SLOT(close()));
    connect( mAddBtn, SIGNAL(clicked()), this, SLOT(clickAdd()));
    connect( mRemoveBtn, SIGNAL(clicked()), this, SLOT(clickRemove()));
    connect( mClearAllBtn, SIGNAL(clicked()), this, SLOT(clickClearAll()));
    connect( mOKBtn, SIGNAL(clicked()), this, SLOT(clickOK()));

    initialize();

#if defined(Q_OS_MAC)
    layout()->setSpacing(5);
#endif

    mNameText->setFocus();
    resize(minimumSizeHint().width(), minimumSizeHint().height());
}

LinkManDlg::~LinkManDlg()
{

}

void LinkManDlg::initialize()
{
    int row = 0;
    QStringList sLinkFields = { tr( "Name" ), tr("Type"), tr( "URI" ) };

    mLinkTable->clear();
    mLinkTable->horizontalHeader()->setStretchLastSection( true );
    mLinkTable->setColumnCount( sLinkFields.size() );
    mLinkTable->setHorizontalHeaderLabels( sLinkFields );
    mLinkTable->verticalHeader()->setVisible(false);
    mLinkTable->horizontalHeader()->setStyleSheet( kTableStyle );
    mLinkTable->setSelectionBehavior(QAbstractItemView::SelectRows);
    mLinkTable->setEditTriggers(QAbstractItemView::NoEditTriggers);

    QString strLinks = berApplet->settingsMgr()->linkList();

    QStringList listLink = strLinks.split( "\n" );
    for( int i = 0; i < listLink.size(); i++ )
    {
        QString strNameURI = listLink.at(i);
        QStringList nameVal = strNameURI.split( "##" );
        if( nameVal.size() < 3 ) continue;

        QString strName = nameVal.at(0);
        QString strType = nameVal.at(1);
        QString strURI = nameVal.at(2);

        mLinkTable->insertRow(row);
        mLinkTable->setRowHeight(row, 10);
        mLinkTable->setItem( row, 0, new QTableWidgetItem( QString("%1").arg( strName )));
        mLinkTable->setItem( row, 1, new QTableWidgetItem( QString("%1").arg( strType )));
        mLinkTable->setItem( row, 2, new QTableWidgetItem( QString("%1").arg( strURI )));

        row++;
    }
}

void LinkManDlg::clickAdd()
{
    QString strURI = mURIText->text();
    QString strName = mNameText->text();
    QString strType = "html";

    if( strName.length() < 1 )
    {
        berApplet->warningBox( tr( "Enter a name" ), this );
        mNameText->setFocus();
        return;
    }

    if( strURI.length() < 1 )
    {
        berApplet->warningBox( tr( "Enter a URI" ), this );
        mURIText->setFocus();
        return;
    }

    if( isHTTP( strURI ) == false )
    {
        berApplet->warningBox( tr( "URI is not an HTTP link" ), this );
        mURIText->setFocus();
        return;
    }

    if( mTextCheck->isChecked() ) strType = "txt";

    int row = mLinkTable->rowCount();
    mLinkTable->insertRow(row);
    mLinkTable->setRowHeight(row, 10);
    mLinkTable->setItem( row, 0, new QTableWidgetItem( QString("%1").arg( strName ).simplified()));
    mLinkTable->setItem( row, 1, new QTableWidgetItem( QString("%1").arg( strType ).simplified()));
    mLinkTable->setItem( row, 2, new QTableWidgetItem( QString("%1").arg( strURI ).simplified()));

    mURIText->clear();
    mNameText->clear();
}

void LinkManDlg::clickRemove()
{
    int row = mLinkTable->currentRow();
    if( row < 0 )
    {
        berApplet->warningBox( tr( "Select URI" ), this );
        return;
    }

    bool bVal = berApplet->yesOrCancelBox( tr( "Do you want to remove it?" ), this, true );
    if( bVal == false ) return;

    mLinkTable->removeRow(row);
}

void LinkManDlg::clickClearAll()
{
    bool bVal = berApplet->yesOrCancelBox( tr( "Do you want to clear all items?" ), this, true );
    if( bVal == false ) return;

    mLinkTable->setRowCount(0);
}

void LinkManDlg::clickOK()
{
    QString strLinkList;
    int rowCount = mLinkTable->rowCount();

    for( int i = 0; i < rowCount; i++ )
    {
        QTableWidgetItem *item0 = mLinkTable->item( i, 0 );
        QTableWidgetItem* item1 = mLinkTable->item( i, 1 );
        QTableWidgetItem* item2 = mLinkTable->item( i, 2 );

        if( item0 == NULL || item1 == NULL ) return;

        QString strLink = QString( "%1##%2##%3\n" ).arg( item0->text() ).arg( item1->text() ).arg( item2->text());
        strLinkList += strLink;
    }

    berApplet->settingsMgr()->setLinkList( strLinkList );
    accept();
}
