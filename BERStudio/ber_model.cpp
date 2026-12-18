/*
 * Copyright (C) 2024 JayKim <jykim74@gmail.com>
 *
 * All rights reserved.
 */
#include <QElapsedTimer>
#include <QGuiApplication>
#include <QClipboard>
#include <QTreeWidget>
#include <QTreeView>
#include <QWidget>
#include <QHeaderView>
#include <QStandardItemModel>


#include "ber_item.h"
#include "ber_model.h"
#include "js_bin.h"
#include "js_error.h"
#include "ber_applet.h"
#include "common.h"
#include "js_pki.h"
#include "js_pki_tools.h"
#include "mainwindow.h"
#include "ber_tree_view.h"
#include "edit_value_dlg.h"
#include "make_ber_dlg.h"

#include "cert_info_dlg.h"
#include "crl_info_dlg.h"
#include "csr_info_dlg.h"
#include "pri_key_info_dlg.h"
#include "cms_info_dlg.h"
#include "passwd_dlg.h"
#include "bin_view_dlg.h"
#include "text_view_dlg.h"
#include "cert_id_dlg.h"
#include "ocsp_rsp_dlg.h"
#include "cmp_info_dlg.h"

BerModel::BerModel( QObject *parent )
    : QStandardItemModel (parent)
{
    binBer_.nLen = 0;
    binBer_.pVal = 0;

    tree_view_ = new BerTreeView;
    tree_view_->setModel( this );

    tree_view_->header()->setVisible(false);

    initialize();
}

BerModel::~BerModel()
{
    if( tree_view_ ) delete tree_view_;
    JS_BIN_reset( &binBer_ );
}

void BerModel::initialize()
{
    clear();
    QStringList labels;
//    labels << tr("BER structure");
    setHorizontalHeaderLabels( labels );
}


void BerModel::setBER(const BIN *pBer )
{
    JS_BIN_reset( &binBer_ );
    if( pBer != NULL ) JS_BIN_copy( &binBer_, pBer );
}

void BerModel::getTablePosition( int nOffset, int *pRow, int *pCol )
{
    if( nOffset < 0 ) return;

    int nRow = int( nOffset / 16 );
    int nCol = ( nOffset % 16) + 1;

    *pRow = nRow;
    *pCol = nCol;
}

int BerModel::getItemInfo( const BIN *pBER, int nOffset, BerItem *pItem )
{
    int nPosition = 0;
    int nTag = 0;
    int nLength = 0;

    if( pBER == NULL || pItem == NULL || nOffset < 0 )
        return JSR_BAD_ARG;

    if( nOffset > (pBER->nLen - 2) )
        return JSR_BER_BAD_OFFSET;

    nTag = pBER->pVal[nOffset + nPosition];

    pItem->SetOffset( nOffset );
    pItem->SetHeaderByte( pBER->pVal[nOffset + nPosition], nPosition );

    nTag &= JS_TAG_MASK;
    nPosition++;

    if( nTag == JS_TAG_MASK )
    {
        int nValue = 0;
        /* Long tag encoded as sequence of 7-bit values.  This doesn't try to
           handle tags > INT_MAX, it'd be pretty peculiar ASN.1 if it had to
           use tags this large */

        do {
            nValue = pBER->pVal[nOffset + nPosition];
            nTag = ( nTag << 7) | ( nValue & 0x7F );
            pItem->SetHeaderByte( nValue, nPosition );
            nPosition++;
        } while( nValue & JS_LEN_XTND && nPosition < 5 );

        if( nPosition >= 5 ) return JSR_BER_BAD_HEADER;
    }

    if( ( nOffset + nPosition ) > pBER->nLen ) return JSR_BER_BAD_OFFSET;

    nLength = pBER->pVal[nOffset + nPosition];
    pItem->SetHeaderByte( pBER->pVal[nOffset + nPosition], nPosition );
    nPosition++;


    if( nLength & JS_LEN_XTND )
    {
        nLength &= JS_LEN_MASK;
        if( nLength > 4 ) return JSR_BER_BAD_LENGTH;

        pItem->SetLength(0);

        if( nLength == 0x00 )
        {
            pItem->SetHeaderSize( nPosition );
            pItem->SetIndefinite( true );
        }
        else
        {
            pItem->SetIndefinite( false );

            for( int i = 0; i < nLength; i++ )
            {
                int nCh = pBER->pVal[nOffset + nPosition];
                pItem->SetLength( (pItem->length_ << 8) | nCh );
                pItem->SetHeaderByte( pBER->pVal[nOffset + nPosition], nPosition );
                nPosition++;
            }

            pItem->SetHeaderSize( nPosition );
            if( pItem->GetLength() > JS_BER_MAX_SIZE )
                return JSR_BER_OVER_MAXSIZE;
        }
    }
    else
    {
        pItem->SetHeaderSize( nPosition );
        pItem->SetIndefinite( false );
        pItem->SetLength( nLength );
    }

    pItem->setText( pItem->GetInfoString( pBER ));

    return JSR_OK;
}

int BerModel::getItemInfo( int nOffset, BerItem *pItem )
{
    return getItemInfo( &binBer_, nOffset, pItem );
}

int BerModel::getConstructedItemInfo( const BIN *pBER, BerItem *pItem, bool bExpand )
{
    int nRet = 0;

    int nOffset = 0;
    int nLevel = 0;
    bool bConstructed = false;
    int nStart = pItem->GetOffset() + pItem->GetHeaderSize();

    if( pBER == NULL || pItem == NULL ) return JSR_BAD_ARG;

    if( nStart >= pBER->nLen ) return JSR_BER_BAD_OFFSET;

    nLevel = pItem->GetLevel() + 1;
    nOffset = nStart;

    // BIT String Unused Bits 값 스킵
    if( pItem->isType( JS_BITSTRING ) == true ) nOffset++;

    do {
        BerItem *pChild = new BerItem;
        pChild->SetOffset( nOffset );
        pChild->SetLevel( nLevel );

        nRet = getItemInfo( pBER, nOffset, pChild );
        if( nRet != 0 )
        {
            berApplet->elog( QString("failed to get item information: %1").arg(JERR(nRet)));
            break;
        }

        pItem->appendRow( pChild );

        if( pChild->isConstructed() == true )
            bConstructed = true;
        else
            bConstructed = false;

        if( bConstructed == true )
        {
            nRet = getConstructedItemInfo( pBER, pChild, bExpand );
            if( nRet != JSR_OK ) return nRet;
        }
        else
        {
            if( bExpand == true )
            {
                if( pChild->isType( JS_OCTETSTRING ) || pChild->isType( JS_BITSTRING ) )
                {
                    int nChildStart = pChild->GetOffset() + pChild->GetHeaderSize();
                    int nChildLen = pChild->GetLength();;

                    if( pChild->isType( JS_BITSTRING ) )
                    {
                        nChildStart++;
                        nChildLen--;
                    }

                    if( JS_BER_isExpandable( &binBer_.pVal[nChildStart], nChildLen ) == 1 )
                    {
                        nRet = getConstructedItemInfo( pBER, pChild, bExpand );
                    }
                }
            }
        }

        nOffset += pChild->GetItemSize();

        if( pItem->GetIndefinite() == false )
        {
            int nEnd = nStart + pItem->GetLength();

            if( nOffset >= nEnd )
                return JSR_OK;
        }
        else
        {
            if( pChild->isEOC() == true )
            {
                int nLen = nOffset - nStart;
                pItem->SetLength( nLen );
                return JSR_OK;
            }
        }

        if( nOffset >= (pBER->nLen - 1) ) return JSR_BER_BAD_OFFSET;

    } while( 1 );

    return nRet;
}

int BerModel::parseTree( bool bExpand )
{
    int ret = 0;
    int offset = 0;

    clear();

    BerItem *pRootItem = new BerItem();
    QStringList labels;

    setHorizontalHeaderLabels( labels );

    pRootItem->SetOffset(offset);
    pRootItem->SetLevel(0);

    ret = getItemInfo( &binBer_, 0, pRootItem );
    if( ret < 0 ) return ret;

    insertRow( 0, pRootItem );
    if( pRootItem->isConstructed() == true )
    {
        ret = getConstructedItemInfo( &binBer_, pRootItem, bExpand );
        if( ret != JSR_OK ) return ret;
    }

    if( bExpand == true )
    {
        if( pRootItem->isType( JS_OCTETSTRING ) || pRootItem->isType( JS_BITSTRING ) )
        {
            int nChildStart = pRootItem->GetHeaderSize();
            int nChildLen = pRootItem->GetLength();

            if( pRootItem->isType( JS_BITSTRING ) )
            {
                nChildStart++;
                nChildLen--;
            }

            if( JS_BER_isExpandable( &binBer_.pVal[nChildStart], nChildLen ) == 1 )
            {
                ret = getConstructedItemInfo( &binBer_, pRootItem, bExpand );
                if( ret != JSR_OK ) return ret;
            }
        }
    }

    return ret;
}

int BerModel::makeTree( bool bExpand )
{
    int ret = parseTree( bExpand );

    tree_view_->viewRoot();
    return ret;
}

int BerModel::resizeItemHead( BIN *pBER, BerItem *pItem, int nModItemLen )
{
    int ret = 0;
    int nOrgLen = 0;
    int nOrgHeadLen = 0;
    BIN binNewHead = {0,0};
    int nDiffLen = 0;
    int nNewLen = 0;

    if( pBER == NULL || pItem == NULL ) return JSR_ERR;

    nOrgLen = pItem->GetLength();
    nOrgHeadLen = pItem->GetHeaderSize();

    if( nModItemLen == 0 )
        return 0;

    nNewLen = nOrgLen;
    nNewLen += nModItemLen;

    if( pItem->GetIndefinite() == true )
    {
        pItem->SetLength( nNewLen );
        return 0;
    }

#ifdef QT_DEBUG
    BIN binOrgHead = {0,0};
    int nLevel = pItem->GetLevel();
    pItem->getHeaderBin( &binOrgHead );
    berApplet->log( "" );
    berApplet->log( QString( "Org Header[%1] : %2" ).arg( nLevel ).arg( getHexString( &binOrgHead)));
    JS_BIN_reset( &binOrgHead );
#endif

    ret = pItem->changeLength( nNewLen, &nDiffLen );
    if( ret != JSR_OK ) goto end;

    pItem->getHeaderBin( &binNewHead );

#ifdef QT_DEBUG
    berApplet->log( QString( "New Header[%1] : %2" ).arg( nLevel ).arg( getHexString( &binNewHead)));
#endif

    ret = JS_BIN_changeBin( pBER, pItem->GetOffset(), nOrgHeadLen, &binNewHead );

end :
    JS_BIN_reset( &binNewHead );
    return ret;
}

int BerModel::resizeHeadToTop( BIN *pBER, BerItem *pItem, int nModItemLen )
{
    int ret = 0;
    BerItem *pParent = NULL;
    int nOrgLen = 0;
    int nNewLen = 0;
    int nModLen = 0;

    nOrgLen = pItem->GetItemSize();
    ret = resizeItemHead( pBER, pItem, nModItemLen );
    if( ret != 0 ) return ret;
    nNewLen = pItem->GetItemSize();

    pParent = (BerItem *)pItem->parent();
    nModLen = nNewLen - nOrgLen;

    while( pParent )
    {
        nOrgLen = pParent->GetItemSize();
        ret = resizeItemHead( pBER, pParent, nModLen );
        if( ret != 0 ) break;

        nNewLen = pParent->GetItemSize();
        nModLen = nNewLen - nOrgLen;

        pParent = (BerItem *)pParent->parent();
    }

    return ret;
}

const BerItem* BerModel::addItem( BerItem* pParentItem, bool bFirst, const BIN *pData )
{
    int ret = 0;
    BIN binMod = {0,0};
    int nPos = 0;
    BerItem *pNewItem = nullptr;

    if( pParentItem == NULL ) return nullptr;

    JS_BIN_copy( &binMod, &binBer_ );

    if( bFirst == true )
    {
        nPos = pParentItem->GetOffset() + pParentItem->GetHeaderSize();
        ret = JS_BIN_insertBin( &binMod, nPos, pData );
        if( ret != 0 ) goto end;
    }
    else
    {
        if( pParentItem->GetIndefinite() == true )
        {
            nPos = pParentItem->GetOffset() + pParentItem->GetHeaderSize() + pParentItem->GetValLength();
            ret = JS_BIN_insertBin( &binMod, nPos, pData );
            if( ret != 0 ) goto end;
        }
        else
        {
            nPos = pParentItem->GetOffset() + pParentItem->GetItemSize();

            ret = JS_BIN_insertBin( &binMod, nPos, pData );
            if( ret != 0 ) goto end;
        }
    }

    resizeHeadToTop( &binMod, pParentItem, pData->nLen );
    setBER( &binMod );
    pNewItem = new BerItem;

    getItemInfo( nPos, pNewItem );
    pNewItem->SetLevel( pParentItem->GetLevel() + 1 );

    if( bFirst == true )
        pParentItem->insertRow( 0, pNewItem );
    else
        pParentItem->appendRow( pNewItem );

end :
    JS_BIN_reset( &binMod );
    return pNewItem;
}

int BerModel::removeItem( BerItem *pItem )
{
    int ret = 0;
    int nDiffLen = 0;
    BIN binMod = {0,0};
    BerItem *pParent = NULL;

    if( pItem == NULL ) return JSR_ERR;

    if( pItem->parent() == NULL ) return JSR_ERR2;

    JS_BIN_copy( &binMod, &binBer_ );

    nDiffLen = pItem->GetItemSize();

    ret = JS_BIN_removeBin( &binMod, pItem->GetOffset(), nDiffLen );
    if( ret != 0 ) goto end;

    pParent = (BerItem *)pItem->parent();
    if( pParent ) resizeHeadToTop( &binMod, pParent, -nDiffLen );

    setBER( &binMod );

    if( pParent )
    {
        int count = pParent->rowCount();
        for( int i = 0; i < count; i++ )
        {
            BerItem *curItem = (BerItem *)pParent->child( i );
            if( curItem == pItem )
            {
                pParent->removeRow( i );
                break;
            }
        }
    }

end :
    JS_BIN_reset( &binMod );
    return ret;
}

int BerModel::modifyItem( BerItem *pItem, const BIN *pValue )
{
    int ret = 0;
    BIN binMod = {0,0};
    BIN binHeader = {0,0};
    BIN binChange = {0,0};

    int nDiffLen = 0;
    int nOrgLen = 0;

    BerItem *pParent = NULL;

    if( pItem == NULL ) return -1;
    JS_BIN_copy( &binMod, &binBer_ );

    nOrgLen = pItem->GetItemSize();

    ret = pItem->changeLength( pValue->nLen, &nDiffLen );
    if( ret != 0 )
    {
        ret = JSR_ERR;
        goto end;
    }

    pItem->getHeaderBin( &binHeader );
    JS_BIN_copy( &binChange, &binHeader );
    JS_BIN_appendBin( &binChange, pValue );

    ret = JS_BIN_changeBin( &binMod, pItem->GetOffset(), nOrgLen, &binChange );
    if( ret != 0 ) goto end;

    pParent = (BerItem *)pItem->parent();
    if( pParent )
    {
        int nModLen = binChange.nLen - nOrgLen;
        resizeHeadToTop( &binMod, pParent, nModLen );
    }

    setBER( &binMod );
end :
    if( ret != 0 ) pItem->changeLength( nOrgLen, &nDiffLen );

    JS_BIN_reset( &binMod );
    JS_BIN_reset( &binHeader );
    JS_BIN_reset( &binChange );

    return ret;
}

int BerModel::changeDefinteItem( BerItem *pItem )
{
    int ret = 0;
    BIN binMod = {0,0};
    BIN binHeader = {0,0};
    BIN binChange = {0,0};

    BYTE    header[16];
    int     header_size = 0;
    int     length = 0;

    int     nModSize = 0;
    BerItem *pParent = NULL;

    memset( header, 0x00, sizeof(header));

    if( pItem == NULL || pItem->isConstructed() == false )
        return JSR_ERR;

    if( pItem->indefinite_ == false )
        return JSR_OK;

    int nCount = pItem->rowCount();
    BerItem *pChild = (BerItem *)pItem->child( nCount - 1 );
    if( pChild == NULL ) return JSR_ERR2;

    if( pChild->isEOC() == false ) return JSR_ERR3;

    JS_BIN_copy( &binMod, &binBer_ );

    /* To Remove 00 00 Item */
    ret = JS_BIN_removeBin( &binMod, pChild->GetOffset(), 2 );
    if( ret != 0 ) goto end;

    nModSize = -2;

    header[0] = pItem->header_[0];
    binChange.pVal = header;
    length = pItem->length_ - 2;

    if( length <= 127 )
    {
        header_size = 2;
        header[1] = length;
    }
    else if( length <= 255 )
    {
        header_size = 3;
        header[1] = 0x81;
        header[2] = length & 0xFF;
        nModSize += 1;
    }
    else if( length <= 65535 )
    {
        header_size = 4;
        header[1] = 0x82;
        header[2] = (length >> 8) & 0xFF;
        header[3] = length & 0xFF;

        nModSize += 2;
    }
    else if( length <= 16777215 )
    {
        header_size = 5;
        header[1] = 0x83;
        header[2] = (length >> 16) & 0xFF;
        header[3] = (length >> 8) & 0xFF;
        header[4] = length & 0xFF;

        nModSize += 3;
    }
    else if( length <= 2147483647 )
    {
        header_size = 6;
        header[1] = 0x84;
        header[2] = (length >> 24) & 0xFF;
        header[3] = (length >> 16) & 0xFF;
        header[4] = (length >> 8) & 0xFF;
        header[5] = length & 0xFF;

        nModSize += 4;
    }
    else
    {
        ret = JSR_ERR4;
        goto end;
    }

    binChange.pVal = header;
    binChange.nLen = header_size;

    ret = JS_BIN_changeBin( &binMod, pItem->GetOffset(), 2, &binChange );
    if( ret != 0 ) goto end;

    pParent = (BerItem *)pItem->parent();
    if( pParent )
    {
        resizeHeadToTop( &binMod, pParent, nModSize );
    }

    pItem->indefinite_ = false;
    pItem->header_size_ = header_size;
    pItem->length_ = length;
    memcpy( pItem->header_, header, header_size );
    pItem->removeRow( nCount - 1);

    setBER( &binMod );
    ret = JSR_OK;

end :
    JS_BIN_reset( &binMod );
    return ret;
}

void BerModel::setCurrentItem( const BerItem *pItem )
{
    if( pItem == NULL ) return;

    tree_view_->expandToTop( pItem );
    QModelIndex idx = pItem->index();
    tree_view_->clicked( idx );
    tree_view_->setCurrentIndex( idx );
}

BerItem* BerModel::currentItem()
{
    return tree_view_->currentItem();
}

const BerItem* BerModel::findItemByOffset( BerItem* pParentItem, int nOffset )
{
    BerItem *pStartItem = NULL;
    const BerItem *pFoundItem = NULL;
    if( pParentItem == nullptr )
    {
        QModelIndex idx = index(0,0);
        pStartItem = (BerItem *)itemFromIndex( idx );
    }
    else
    {
        pStartItem = pParentItem;
    }

    if( pStartItem == NULL ) return nullptr;

    if( pStartItem->GetOffset() == nOffset ) return pStartItem;

    if( pStartItem->GetOffset() > nOffset ) return nullptr;

    if( pStartItem->hasChildren() == true )
    {
        int nCount = pStartItem->rowCount();

        for( int i = 0; i < nCount; i++ )
        {
            BerItem *pChild = (BerItem *)pStartItem->child( i );
            if( pChild->GetOffset() > nOffset ) break;

            pFoundItem = findItemByOffset( pChild, nOffset );
            if( pFoundItem != nullptr ) return pFoundItem;
        }
    }

    return nullptr;
}

const BerItem* BerModel::findNextItemByValue( const BerItem* pItem, const BIN *pValue, bool bMatched )
{
    int ret = 0;
    BIN binCurValue = {0,0};
    BerItem *pCurItem = NULL;
    QModelIndex ri;

    if( pValue == NULL )
        return nullptr;

    if( pItem == NULL )
    {
        pCurItem = (BerItem *)item(0,0);
    }
    else
    {
        pCurItem = tree_view_->getNext( (BerItem *)pItem );
    }

    if( pValue == NULL || pValue->nLen <= 0 ) return pCurItem;

    while( pCurItem )
    {
        if( pCurItem->isConstructed() == false )
        {
            if( pCurItem->isType( JS_BITSTRING ))
            {
                binCurValue.pVal = binBer_.pVal + pCurItem->GetOffset() + pCurItem->GetHeaderSize() + 1;
                binCurValue.nLen = pCurItem->GetValLength() - 1;
            }
            else
            {
                binCurValue.pVal = binBer_.pVal + pCurItem->GetOffset() + pCurItem->GetHeaderSize();
                binCurValue.nLen = pCurItem->GetValLength();
            }

            if( bMatched == true )
            {
                ret = JS_BIN_cmp( &binCurValue, pValue );
                if( ret == 0 ) return pCurItem;
            }
            else
            {
                ret = JS_BIN_memmem( &binCurValue, pValue );
                if( ret >= 0 ) return pCurItem;
            }
        }

        pCurItem = tree_view_->getNext( pCurItem );
    }

    return nullptr;
}

const BerItem* BerModel::findPrevItemByValue( const BerItem* pItem, const BIN *pValue, bool bMatched )
{
    int ret = 0;
    BIN binCurValue = {0,0};
    BerItem *pCurItem = NULL;
    QModelIndex ri;

    if( pValue == NULL )
        return nullptr;

    if( pItem == NULL )
    {
        pCurItem = (BerItem *)item(0,0);
    }
    else
    {
        pCurItem = tree_view_->getPrev( (BerItem *)pItem );
    }

    if( pValue == NULL || pValue->nLen <= 0 ) return pCurItem;

    while( pCurItem )
    {
        if( pCurItem->isConstructed() == false )
        {
            if( pCurItem->isType( JS_BITSTRING ))
            {
                binCurValue.pVal = binBer_.pVal + pCurItem->GetOffset() + pCurItem->GetHeaderSize() + 1;
                binCurValue.nLen = pCurItem->GetValLength() - 1;
            }
            else
            {
                binCurValue.pVal = binBer_.pVal + pCurItem->GetOffset() + pCurItem->GetHeaderSize();
                binCurValue.nLen = pCurItem->GetValLength();
            }

            if( bMatched == true )
            {
                ret = JS_BIN_cmp( &binCurValue, pValue );
                if( ret == 0 ) return pCurItem;
            }
            else
            {
                ret = JS_BIN_memmem( &binCurValue, pValue );
                if( ret >= 0 ) return pCurItem;
            }
        }

        pCurItem = tree_view_->getPrev( pCurItem );
    }

    return nullptr;
}


const BerItem* BerModel::findNextItemByValue( const BerItem* pItem, BYTE cTag, const BIN *pValue, bool bMatched )
{
    int ret = 0;
    BIN binCurValue = {0,0};
    BerItem *pCurItem = NULL;
    QModelIndex ri;

    if( pValue == NULL )
        return nullptr;

    if( pItem == NULL )
    {
        pCurItem = (BerItem *)item(0,0);
    }
    else
    {
        pCurItem = tree_view_->getNext( (BerItem *)pItem );
    }

    while( pCurItem )
    {
        if( cTag == pCurItem->GetTag() )
        {
            if( pValue == NULL || pValue->nLen == 0 ) return pCurItem;

            if( pCurItem->isConstructed() == false )
            {
                if( pCurItem->isType( JS_BITSTRING ))
                {
                    binCurValue.pVal = binBer_.pVal + pCurItem->GetOffset() + pCurItem->GetHeaderSize() + 1;
                    binCurValue.nLen = pCurItem->GetValLength() - 1;
                }
                else
                {
                    binCurValue.pVal = binBer_.pVal + pCurItem->GetOffset() + pCurItem->GetHeaderSize();
                    binCurValue.nLen = pCurItem->GetValLength();
                }

                if( bMatched == true )
                {
                    ret = JS_BIN_cmp( &binCurValue, pValue );
                    if( ret == 0 ) return pCurItem;
                }
                else
                {
                    ret = JS_BIN_memmem( &binCurValue, pValue );
                    if( ret >= 0 ) return pCurItem;
                }
            }
        }

        pCurItem = tree_view_->getNext( pCurItem );
    }

    return nullptr;
}

const BerItem* BerModel::findPrevItemByValue( const BerItem* pItem, BYTE cTag, const BIN *pValue, bool bMatched )
{
    int ret = 0;
    BIN binCurValue = {0,0};
    BerItem *pCurItem = NULL;
    QModelIndex ri;

    if( pValue == NULL )
        return nullptr;

    if( pItem == NULL )
    {
        pCurItem = (BerItem *)item(0,0);
    }
    else
    {
        pCurItem = tree_view_->getPrev( (BerItem *)pItem );
    }

    while( pCurItem )
    {
        if( cTag == pCurItem->GetTag() )
        {
            if( pValue == NULL || pValue->nLen == 0 ) return pCurItem;

            if( pCurItem->isConstructed() == false )
            {
                if( pCurItem->isType( JS_BITSTRING ))
                {
                    binCurValue.pVal = binBer_.pVal + pCurItem->GetOffset() + pCurItem->GetHeaderSize() + 1;
                    binCurValue.nLen = pCurItem->GetValLength() - 1;
                }
                else
                {
                    binCurValue.pVal = binBer_.pVal + pCurItem->GetOffset() + pCurItem->GetHeaderSize();
                    binCurValue.nLen = pCurItem->GetValLength();
                }

                if( bMatched == true )
                {
                    ret = JS_BIN_cmp( &binCurValue, pValue );
                    if( ret == 0 ) return pCurItem;
                }
                else
                {
                    ret = JS_BIN_memmem( &binCurValue, pValue );
                    if( ret >= 0 ) return pCurItem;
                }
            }
        }

        pCurItem = pCurItem = tree_view_->getPrev( pCurItem );
    }

    return nullptr;
}


void BerModel::selectValue( BerItem *pItem, const BIN *pValue, bool bPart )
{
    int nStart = 0;
    int nLen = 0;
    if( pItem == NULL) return;

    if( pValue == NULL || pValue->nLen <= 0 ) return;

    BIN binCurValue;
    binCurValue.pVal = binBer_.pVal + pItem->GetOffset() + pItem->GetHeaderSize();
    binCurValue.nLen = pItem->GetValLength();

    int ret = JS_BIN_memmem( &binCurValue, pValue );
    if( ret < 0 ) return;

    if( bPart == true )
        nStart = pItem->GetHeaderSize() + ret;
    else
        nStart = pItem->GetOffset() + pItem->GetHeaderSize() + ret;

    nLen = pValue->nLen;

    QTableWidget *pTable = berApplet->mainWindow()->rightTable();

    for( int i = 0; i < nLen; i++ )
    {
        int nRow = 0;
        int nCol = 0;
        getTablePosition( nStart + i, &nRow, &nCol );
        QTableWidgetItem *pTableItem = pTable->item( nRow, nCol );
        if( pTableItem ) pTableItem->setSelected(true);
    }
}

const QStringList BerModel::getPosition( BerItem *pItem )
{
    QStringList listPos;

    const BerItem *pCurrent = nullptr;
    pCurrent = pItem;

    while( pCurrent )
    {
        listPos.insert(0, QString("%1").arg( pCurrent->row() ) );

        pCurrent = (BerItem *)pCurrent->parent();
    }

    return listPos;
}

int BerModel::getPosition( BerItem *pItem, QString& strPostion )
{
    QStringList listPos;

    const BerItem *pCurrent = nullptr;
    pCurrent = pItem;

    while( pCurrent )
    {
        listPos.insert(0, QString("%1").arg( pCurrent->row() ) );

        pCurrent = (BerItem *)pCurrent->parent();
    }

    for( int i = 0; i < listPos.size(); i++ )
    {
        if( i == 0 )
            strPostion += QString( "%1" ).arg( listPos.at(i) );
        else
            strPostion += QString( "-%1" ).arg( listPos.at(i) );
    }

    return listPos.size();
}

BerItem* BerModel::findItemByPostion( const QStringList listPos )
{
    BerItem* item = nullptr;
    QModelIndex ri = index(0,0);
    BerItem* root = (BerItem *)itemFromIndex( ri );

    if( root == nullptr ) return nullptr;

    if( listPos.at(0) != "0" )
        return nullptr;

    item = root;

    for( int i = 0; i < listPos.size(); i++ )
    {
        QString strPos = listPos.at(i);

        if( item->row() != strPos.toInt() )
            return nullptr;

        if( i < ( listPos.size() - 1 ) )
        {
            QString strNext = listPos.at( i + 1 );
            if( item->hasChildren() == false )
                return nullptr;

            item = (BerItem *)item->child( strNext.toInt(), 0 );
            if( item == nullptr ) return nullptr;
        }
    }

    return item;
}


void BerModel::CopyAsHex()
{
    char *pHex = NULL;
    BerItem* item = tree_view_->currentItem();
    if( item == NULL )
    {
        berApplet->warningBox( tr( "There are no items selected."), tree_view_ );
        return;
    }

    QClipboard *clipboard = QGuiApplication::clipboard();
    BIN binData = {0,0};

    JS_BIN_set( &binData, binBer_.pVal + item->GetOffset(), item->GetHeaderSize() + item->GetLength() );
    JS_BIN_encodeHex( &binData, &pHex );
    clipboard->setText(pHex);
    if( pHex ) JS_free(pHex);
    JS_BIN_reset(&binData);
}

void BerModel::CopyAsBase64()
{
    char *pBase64 = NULL;
    BerItem* item = tree_view_->currentItem();
    if( item == NULL )
    {
        berApplet->warningBox( tr( "There are no items selected."), tree_view_ );
        return;
    }

    QClipboard *clipboard = QGuiApplication::clipboard();
    BIN binData = {0,0};

    JS_BIN_set( &binData, binBer_.pVal + item->GetOffset(), item->GetHeaderSize() + item->GetLength() );
    JS_BIN_encodeBase64( &binData, &pBase64 );
    clipboard->setText(pBase64);
    if( pBase64 ) JS_free(pBase64);
    JS_BIN_reset(&binData);
}

void BerModel::copy()
{
    BerItem* item = tree_view_->currentItem();
    if( item == NULL )
    {
        berApplet->warningBox( tr( "There are no items selected."), tree_view_ );
        return;
    }

    QClipboard *clipboard = QGuiApplication::clipboard();

    QString strLog = berApplet->mainWindow()->getInfo();
    clipboard->setText(strLog);
}

const QString BerModel::SaveNode()
{
    QString strPath;
    QString fileName = berApplet->findSaveFile( tree_view_, JS_FILE_TYPE_BER, strPath );
    if( fileName.length() < 1 ) return "";

    BerItem* item = tree_view_->currentItem();
    if( item == NULL ) return "";

    BIN binData = {0,0};


    JS_BIN_set( &binData, binBer_.pVal + item->GetOffset(), item->GetHeaderSize() + item->GetLength() );
    JS_BIN_fileWrite( &binData, fileName.toLocal8Bit().toStdString().c_str());
    JS_BIN_reset( &binData );

    return fileName;
}

void BerModel::SaveNodeValue()
{
    QString strPath;
    QString fileName = berApplet->findSaveFile( tree_view_, JS_FILE_TYPE_BER, strPath );
    if( fileName.length() < 1 ) return;

    BerItem* item = tree_view_->currentItem();
    if( item == NULL ) return;

    BIN binData = {0,0};

    JS_BIN_set( &binData, binBer_.pVal + item->GetOffset() + item->GetHeaderSize(), item->GetValLength() );
    JS_BIN_fileWrite( &binData, fileName.toLocal8Bit().toStdString().c_str());
    JS_BIN_reset(&binData);
}

void BerModel::EditValue()
{
    int ret = 0;
    BerItem* item = tree_view_->currentItem();

    if( item == NULL )
    {
        berApplet->warningBox( tr( "No items available" ), tree_view_ );
        return;
    }

    EditValueDlg editValueDlg;
    editValueDlg.setHeadLabel( tr("Edit BER") );
    editValueDlg.setItem( item );
    ret = editValueDlg.exec();
}

void BerModel::ChangeDefinite()
{
    int ret = 0;
    QStringList listPos;

    BerItem* item = tree_view_->currentItem();
    if( item == NULL )
    {
        berApplet->warningBox( tr( "No items available" ), tree_view_ );
        return;
    }

    if( item->isConstructed() == false || item->indefinite_ == false ) return;
    bool bVal = berApplet->yesOrCancelBox( tr( "Are you sure you want to change to definite length?" ), tree_view_, false );
    if( bVal == false ) return;

    listPos = getPosition( item );

    ret = changeDefinteItem( item );
    if( ret == JSR_OK )
    {
        berApplet->mainWindow()->reloadData();
        const BerItem *findItem = findItemByPostion( listPos );

        if( findItem ) setCurrentItem( findItem );

        berApplet->messageBox( tr("Changed to a definite length."), tree_view_ );
    }
    else
    {
        berApplet->warningBox( tr("Failed to change the definite length: %1").arg( JERR(ret)), tree_view_ );
    }
}

void BerModel::BinView()
{
    BerItem* item = tree_view_->currentItem();
    if( item == NULL )
    {
        berApplet->warningBox( tr( "There are no items selected."), tree_view_ );
        return;
    }

    BIN binData = {0,0};
    item->getNodeBin( &binBer_, &binData );

    BinViewDlg binView;
    binView.setData( &binData, item->offset_ );
    binView.exec();
    JS_BIN_reset( &binData );
}

void BerModel::TextView()
{
    BerItem* item = tree_view_->currentItem();
    if( item == NULL )
    {
        berApplet->warningBox( tr( "There are no items selected."), tree_view_ );
        return;
    }

    BIN binData = {0,0};
    item->getNodeBin( &binBer_, &binData );

    TextViewDlg textView;
    textView.setData( &binData, item->GetOffset() );
    textView.exec();

    JS_BIN_reset( &binData );
}

void BerModel::InsertBER()
{
    int ret = 0;
    BIN binData = {0,0};

    BerItem* item = tree_view_->currentItem();
    if( item == NULL ) return;

    if( item->isConstructed() == false ) return;

    MakeBerDlg makeBer;
    makeBer.setHeadLabel( tr( "Insert BER" ));

    ret = makeBer.exec();

    if( ret == QDialog::Accepted )
    {
        bool bVal = berApplet->yesOrCancelBox( tr( "Are you sure you want to add it?" ), tree_view_, false );
        if( bVal == false ) return;

        QString strData = makeBer.getData();
        bool bFirst = makeBer.mFirstSetCheck->isChecked();

        JS_BIN_decodeHex( strData.toStdString().c_str(), &binData );

        const BerItem* newItem = addItem( item, bFirst, &binData );
        if( newItem )
        {
            QStringList listPos = getPosition( (BerItem *)newItem );
            berApplet->mainWindow()->reloadData();
            const BerItem *findItem = findItemByPostion( listPos );
            if( findItem ) setCurrentItem( findItem );
        }
        else
        {
            berApplet->warningBox( tr( "failed to insert" ), tree_view_ );
        }
    }

end:
    JS_BIN_reset( &binData );
}

void BerModel::ViewBER()
{
    int ret = 0;
    BIN binNode = {0,0};

    BerItem* item = tree_view_->currentItem();
    if( item->isConstructed() == false ) return;

    item->getNodeBin( &binBer_, &binNode );

    ret = JS_PKI_getBERFormat( &binNode );
    if( ret < 0 ) goto end;

    if( ret == JS_PKI_BER_TYPE_CERTIFICATE )
    {
        CertInfoDlg certInfo;
        certInfo.setCertBIN( &binNode );
        certInfo.exec();
    }
    else if( ret == JS_PKI_BER_TYPE_CRL )
    {
        CRLInfoDlg crlInfo;
        crlInfo.setCRL_BIN( &binNode );
        crlInfo.exec();
    }
    else if( ret == JS_PKI_BER_TYPE_CSR )
    {
        CSRInfoDlg csrInfo;
        csrInfo.setReqBIN( &binNode );
        csrInfo.exec();
    }
    else if( ret == JS_PKI_BER_TYPE_PUB_KEY )
    {
        PriKeyInfoDlg priKeyInfo;
        priKeyInfo.setPublicKey( &binNode );
        priKeyInfo.exec();
    }
    else if( ret == JS_PKI_BER_TYPE_PRI_KEY )
    {
        PriKeyInfoDlg priKeyInfo;
        priKeyInfo.setPrivateKey( &binNode );
        priKeyInfo.exec();
    }
    else if( ret == JS_PKI_BER_TYPE_PRI_KEY_INFO )
    {
        BIN binPri = {0,0};
        JS_PKI_decodePrivateKeyInfo( &binNode, &binPri );

        PriKeyInfoDlg priKeyInfo;
        priKeyInfo.setPrivateKey( &binPri );
        priKeyInfo.exec();
        JS_BIN_reset( &binPri );
    }
    else if( ret == JS_PKI_BER_TYPE_ENC_PRI_KEY )
    {
        PasswdDlg passDlg;
        QString strPass;
        BIN binPri = {0,0};
        PriKeyInfoDlg priKeyInfo;

        if( passDlg.exec() != QDialog::Accepted )
            goto end;

        strPass = passDlg.mPasswdText->text();

        ret = JS_PKI_decryptPrivateKey( strPass.toStdString().c_str(), &binNode, NULL, &binPri );
        if( ret != 0 )
        {
            berApplet->warningBox( tr( "failed to decrypt private key: %1").arg(ret), tree_view_);
            goto end;
        }

        priKeyInfo.setPrivateKey( &binPri );
        priKeyInfo.exec();
    }
    else if( ret == JS_PKI_BER_TYPE_CMS || ret == JS_PKI_BER_TYPE_PKCS7)
    {
        CMSInfoDlg cmsInfo;
        cmsInfo.setCMS( &binNode );
        cmsInfo.exec();
    }
    else if( ret == JS_PKI_BER_TYPE_OCSP_RSP )
    {
//        CertIDDlg certID;
//        certID.setResponse( &binNode );
//        certID.exec();
        OCSPRspDlg ocspRsp;
        ocspRsp.setResponse( &binNode );
        ocspRsp.exec();
    }
    else if( ret == JS_PKI_BER_TYPE_CMP_MSG )
    {
        CMPInfoDlg cmpInfo;
        cmpInfo.setMsg( &binNode );
        cmpInfo.exec();
    }

    ret = JSR_OK;

end :
    if( ret < 0 )
        berApplet->warningBox( tr( "This node cannot be viewed: %1" ).arg(JERR(ret)), tree_view_ );

    JS_BIN_reset( &binNode );
}

void BerModel::DeleteBER()
{
    int ret = 0;

    BerItem* item = tree_view_->currentItem();
    BerItem* parent = (BerItem *)item->parent();

    if( item == NULL )
    {
        berApplet->warningBox( tr( "No items available" ), tree_view_ );
        return;
    }

    if( item->parent() == nullptr )
    {
        berApplet->warningBox( tr( "Top-level items cannot be deleted" ), tree_view_ );
        return;
    }

    bool bVal = berApplet->yesOrCancelBox( tr("Are you sure you want to delete it?"), tree_view_, true );
    if( bVal == false ) return;

    ret = removeItem( item );
    if( ret == JSR_OK )
    {
        if( parent )
        {
            int nOffset = parent->GetOffset();

            QStringList listPos;
            berApplet->mainWindow()->reloadData();

            listPos = getPosition( parent );
            const BerItem *findItem = findItemByPostion( listPos );
            if( findItem ) setCurrentItem( findItem );
        }
    }
    else
    {
        berApplet->warningBox( tr( "failed to delete: %1").arg( JERR(ret)), tree_view_ );
    }
}
